#include <windows.h>

#if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0602
typedef struct _CREATEFILE2_EXTENDED_PARAMETERS {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} CREATEFILE2_EXTENDED_PARAMETERS, *PCREATEFILE2_EXTENDED_PARAMETERS,
    *LPCREATEFILE2_EXTENDED_PARAMETERS;
#endif

typedef struct WAITER {
    struct WAITER *next;
    VOID *address;
    CONDITION_VARIABLE cv;
    LONG signaled;
} WAITER;

static CRITICAL_SECTION g_wait_lock;
static CRITICAL_SECTION g_ptrack_lock;
static WAITER *g_waiters;
static void install_hooks(void);
BOOL WINAPI CreateProcessW(LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
BOOL WINAPI UpdateProcThreadAttribute(LPPROC_THREAD_ATTRIBUTE_LIST,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
HRESULT WINAPI CreatePseudoConsole(COORD size, HANDLE hInput, HANDLE hOutput, DWORD dwFlags, HANDLE *phPC);
HRESULT WINAPI ResizePseudoConsole(HANDLE hPC, COORD size);
VOID WINAPI ClosePseudoConsole(HANDLE hPC);

typedef BOOL (WINAPI *CPW_T)(LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *UPTA_T)(LPPROC_THREAD_ATTRIBUTE_LIST,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
typedef BOOL (WINAPI *CPAUW_T)(HANDLE,LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *GTI_T)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
static CPW_T g_real_cpw;
static UPTA_T g_real_upta;
static CPAUW_T g_real_cpauw;
static GTI_T g_real_gti;
BOOL WINAPI CreateProcessAsUserW(HANDLE,LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
BOOL WINAPI GetTokenInformation(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
typedef HMODULE (WINAPI *LLE_T)(LPCWSTR,HANDLE,DWORD);
static LLE_T g_real_lle;

static HINSTANCE g_k32inst;

static WCHAR lower_path_w7(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return (WCHAR)(c + (L'a' - L'A'));
    return c;
}

static DWORD lenw_local_w7(LPCWSTR s) {
    DWORD n = 0;
    while (s[n]) n++;
    return n;
}

static int path_entry_equal_w7(LPCWSTR a, DWORD alen, LPCWSTR b) {
    DWORD i;
    if (alen != lenw_local_w7(b)) return 0;
    for (i = 0; i < alen; i++) {
        if (lower_path_w7(a[i]) != lower_path_w7(b[i])) return 0;
    }
    return 1;
}

static int path_has_runtime_prefix_w7(LPCWSTR path, LPCWSTR dir, LPCWSTR bindir) {
    LPCWSTR p = path;
    LPCWSTR start;
    if (!path) return 0;
    start = p;
    while (*p && *p != L';') p++;
    if (!path_entry_equal_w7(start, (DWORD)(p - start), dir)) return 0;
    if (!*p) return 0;
    start = p + 1;
    p = start;
    while (*p && *p != L';') p++;
    return path_entry_equal_w7(start, (DWORD)(p - start), bindir);
}

/* Keep the extraction layout usable when the real rex.exe is launched
 * directly by Explorer or third-party software. The shim is always beside
 * rex.exe in the root layout (and beside rex-server.exe in bin), so adding
 * its directory and the adjacent bin directory replaces the old proxy's
 * process-local PATH injection without another launcher process. */
static void prepend_runtime_dirs_w7(HINSTANCE inst) {
    WCHAR mod[MAX_PATH];
    WCHAR dir[MAX_PATH];
    WCHAR bindir[MAX_PATH];
    WCHAR missing[(MAX_PATH * 2) + 4];
    DWORD n;
    DWORD i;
    DWORD out = 0;
    DWORD need;
    LPWSTR oldpath;
    LPWSTR newpath;
    DWORD oldlen;

    n = GetModuleFileNameW(inst, mod, MAX_PATH - 1);
    if (!n || n >= MAX_PATH - 1) return;
    for (i = 0; i < n; i++) dir[i] = mod[i];
    dir[n] = 0;
    while (n > 0 && dir[n] != L'\\') n--;
    dir[n] = 0;
    if (!dir[0]) return;

    for (i = 0; dir[i] && i < MAX_PATH - 5; i++) bindir[i] = dir[i];
    bindir[i] = 0;
    i = lenw_local_w7(bindir);
    if (i + 4 < MAX_PATH) {
        bindir[i++] = L'\\';
        bindir[i++] = L'b';
        bindir[i++] = L'i';
        bindir[i++] = L'n';
        bindir[i] = 0;
    }

    need = GetEnvironmentVariableW(L"PATH", NULL, 0);
    oldlen = need ? need - 1 : 0;
    oldpath = (LPWSTR)LocalAlloc(LMEM_FIXED, (oldlen + 1) * sizeof(WCHAR));
    if (!oldpath) return;
    if (oldlen) GetEnvironmentVariableW(L"PATH", oldpath, oldlen + 1);
    else oldpath[0] = 0;

    if (path_has_runtime_prefix_w7(oldpath, dir, bindir)) {
        LocalFree(oldpath);
        return;
    }

    /* Keep rex's own bin ahead of any system OpenSSH even when an inherited
     * PATH already mentions it later. Child processes inherit this canonical
     * prefix and skip the rewrite, so the entries are not prepended forever. */
    missing[0] = 0;
    for (i = 0; dir[i]; i++) missing[out++] = dir[i];
    missing[out++] = L';';
    for (i = 0; bindir[i]; i++) missing[out++] = bindir[i];
    missing[out++] = L';';
    missing[out] = 0;

    newpath = (LPWSTR)LocalAlloc(LMEM_FIXED, (out + oldlen + 2) * sizeof(WCHAR));
    if (newpath) {
        DWORD p = 0;
        for (i = 0; i < out; i++) newpath[p++] = missing[i];
        for (i = 0; i < oldlen; i++) newpath[p++] = oldpath[i];
        newpath[p] = 0;
        SetEnvironmentVariableW(L"PATH", newpath);
        LocalFree(newpath);
    }
    LocalFree(oldpath);
}

static void append_wide_w7(LPWSTR dst, LPCWSTR src) {
    while (*dst) dst++;
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static void append_ascii_w7(LPWSTR dst, const char *src) {
    while (*dst) dst++;
    while (*src) *dst++ = (WCHAR)*src++;
    *dst = 0;
}

static int module_dir_w7(HINSTANCE inst, LPWSTR out, DWORD cap) {
    WCHAR mod[MAX_PATH];
    DWORD n;
    DWORD i;
    if (!out || cap < 2) return 0;
    n = GetModuleFileNameW(inst, mod, MAX_PATH - 1);
    if (!n || n >= MAX_PATH - 1 || n + 1 > cap) return 0;
    for (i = 0; i < n; i++) out[i] = mod[i];
    out[n] = 0;
    while (n > 0 && out[n] != L'\\') n--;
    out[n] = 0;
    return out[0] != 0;
}

static const char *install_shim_names_w7[] = {
    "k32w7.dll", "ntw7.dll", "u32w7.dll", "uiaw7.dll",
    "k32w7xxx.dll", "w7bcryptprimitiv.dll",
    0
};

static WCHAR install_shim_dir_w7[MAX_PATH];

static void copy_install_shims_w7(LPCWSTR installdir) {
    WCHAR src[MAX_PATH + 80];
    WCHAR dst[MAX_PATH + 80];
    DWORD i;
    if (!install_shim_dir_w7[0] || !installdir || !installdir[0]) return;
    if (path_entry_equal_w7(installdir, lenw_local_w7(installdir), install_shim_dir_w7)) return;
    for (i = 0; install_shim_names_w7[i]; i++) {
        HANDLE hs;
        HANDLE hd;
        DWORD ssz;
        DWORD dsz = 0xffffffff;
        src[0] = 0;
        append_wide_w7(src, install_shim_dir_w7);
        append_ascii_w7(src, "\\");
        append_ascii_w7(src, install_shim_names_w7[i]);
        dst[0] = 0;
        append_wide_w7(dst, installdir);
        append_ascii_w7(dst, "\\");
        append_ascii_w7(dst, install_shim_names_w7[i]);

        hs = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hs == INVALID_HANDLE_VALUE) continue;
        ssz = GetFileSize(hs, NULL);
        CloseHandle(hs);
        hd = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            dsz = GetFileSize(hd, NULL);
            CloseHandle(hd);
        }
        if (dsz != ssz) CopyFileW(src, dst, FALSE);
    }
}

static DWORD WINAPI install_repair_thread_w7(LPVOID unused) {
    (void)unused;
    for (;;) {
        HKEY hk;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Superlogical.Rex",
                0, KEY_READ, &hk) == ERROR_SUCCESS) {
            WCHAR buf[MAX_PATH];
            DWORD blen = sizeof(buf);
            DWORD type = 0;
            if (RegQueryValueExW(hk, L"InstallLocation", NULL, &type,
                    (LPBYTE)buf, &blen) == ERROR_SUCCESS && type == REG_SZ) {
                DWORD chars = blen / sizeof(WCHAR);
                DWORD n;
                if (chars >= MAX_PATH) chars = MAX_PATH - 1;
                buf[chars] = 0;
                n = lenw_local_w7(buf);
                while (n && buf[n - 1] == L'\\') buf[--n] = 0;
                if (n) copy_install_shims_w7(buf);
            }
            RegCloseKey(hk);
        }
        Sleep(1500);
    }
    return 0;
}

static int process_is_rex_exe_w7(void) {
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH - 1);
    static const WCHAR tail[] = L"rex.exe";
    DWORD tl = 7;
    DWORD i;
    if (!n || n >= MAX_PATH - 1 || n < tl) return 0;
    for (i = 0; i < tl; i++) {
        if (lower_path_w7(path[n - tl + i]) != tail[i]) return 0;
    }
    return n == tl || path[n - tl - 1] == L'\\';
}

/* Recreate the old installer repair without a separate proxy process: while
 * the real rex.exe is running, copy the shim DLLs beside any custom install
 * location that Rex's own setup writes to the uninstall registry key. */
static void start_install_repair_w7(HINSTANCE inst) {
    if (!process_is_rex_exe_w7()) return;
    if (!module_dir_w7(inst, install_shim_dir_w7, MAX_PATH)) return;
    CreateThread(NULL, 0, install_repair_thread_w7, NULL, 0, NULL);
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    g_k32inst=inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE hf;DWORD nw;char msg[]="k32w7 dllmain";char pa[MAX_PATH];
        InitializeCriticalSection(&g_wait_lock);
        InitializeCriticalSection(&g_ptrack_lock);
        prepend_runtime_dirs_w7(inst);
        start_install_repair_w7(inst);
        install_hooks();
        if(GetTempPathA(MAX_PATH-20,pa)){lstrcatA(pa,"rexk32w7.log");hf=CreateFileA(pa,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);if(hf!=INVALID_HANDLE_VALUE){SetFilePointer(hf,0,NULL,FILE_END);WriteFile(hf,msg,sizeof(msg)-1,&nw,NULL);CloseHandle(hf);}}
    } else if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_wait_lock);
    }
    return TRUE;
}

static int bytes_equal(volatile const unsigned char *a, const unsigned char *b, SIZE_T n) {
    SIZE_T i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

BOOL WINAPI WaitOnAddress(volatile VOID *Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds) {
    WAITER w;
    BOOL result = TRUE;
    ULONGLONG deadline = 0;

    if (Address == NULL || CompareAddress == NULL ||
        (AddressSize != 1 && AddressSize != 2 && AddressSize != 4 && AddressSize != 8)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (dwMilliseconds != INFINITE) {
        deadline = GetTickCount64() + dwMilliseconds;
    }

    EnterCriticalSection(&g_wait_lock);
    if (!bytes_equal((volatile const unsigned char *)Address, (const unsigned char *)CompareAddress, AddressSize)) {
        LeaveCriticalSection(&g_wait_lock);
        return TRUE;
    }

    InitializeConditionVariable(&w.cv);
    w.address = (VOID *)Address;
    w.signaled = 0;
    w.next = g_waiters;
    g_waiters = &w;

    while (!w.signaled) {
        DWORD remaining = INFINITE;
        if (dwMilliseconds != INFINITE) {
            ULONGLONG now = GetTickCount64();
            if (now >= deadline) {
                result = FALSE;
                SetLastError(ERROR_TIMEOUT);
                break;
            }
            remaining = (DWORD)(deadline - now);
            if (remaining == 0) remaining = 1;
        }
        if (!SleepConditionVariableCS(&w.cv, &g_wait_lock, remaining)) {
            if (GetLastError() == ERROR_TIMEOUT) {
                result = FALSE;
            }
            break;
        }
    }

    {
        WAITER **pp = &g_waiters;
        while (*pp) {
            if (*pp == &w) {
                *pp = w.next;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    LeaveCriticalSection(&g_wait_lock);
    return result;
}

VOID WINAPI WakeByAddressSingle(PVOID Address) {
    WAITER *w;
    EnterCriticalSection(&g_wait_lock);
    for (w = g_waiters; w; w = w->next) {
        if (w->address == Address) {
            w->signaled = 1;
            WakeConditionVariable(&w->cv);
            break;
        }
    }
    LeaveCriticalSection(&g_wait_lock);
}

VOID WINAPI WakeByAddressAll(PVOID Address) {
    WAITER *w;
    EnterCriticalSection(&g_wait_lock);
    for (w = g_waiters; w; w = w->next) {
        if (w->address == Address) {
            w->signaled = 1;
            WakeConditionVariable(&w->cv);
        }
    }
    LeaveCriticalSection(&g_wait_lock);
}

LONG WINAPI RtlWaitOnAddress(volatile VOID *Address, PVOID CompareAddress, SIZE_T AddressSize, PLARGE_INTEGER Timeout) {
    DWORD ms = INFINITE;
    BOOL ok;
    if (Timeout != NULL) {
        if (Timeout->QuadPart < 0) {
            ULONGLONG units = (ULONGLONG)(-Timeout->QuadPart);
            ULONGLONG ms64 = (units + 9999) / 10000;
            ms = ms64 > 0xfffffffe ? 0xfffffffe : (DWORD)ms64;
        } else if (Timeout->QuadPart == 0) {
            ms = 0;
        } else {
            FILETIME nowft;
            ULONGLONG now, target = (ULONGLONG)Timeout->QuadPart;
            GetSystemTimeAsFileTime(&nowft);
            now = ((ULONGLONG)nowft.dwHighDateTime << 32) | nowft.dwLowDateTime;
            if (target <= now) {
                ms = 0;
            } else {
                ULONGLONG ms64 = (target - now + 9999) / 10000;
                ms = ms64 > 0xfffffffe ? 0xfffffffe : (DWORD)ms64;
            }
        }
    }
    ok = WaitOnAddress(Address, CompareAddress, AddressSize, ms);
    return ok ? 0 : 0x00000102L;
}

VOID WINAPI RtlWakeAddressSingle(PVOID Address) {
    WakeByAddressSingle(Address);
}

VOID WINAPI RtlWakeAddressAll(PVOID Address) {
    WakeByAddressAll(Address);
}

VOID WINAPI GetSystemTimePreciseAsFileTime(LPFILETIME lpSystemTimeAsFileTime) {
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

DWORD WINAPI DiscardVirtualMemory(PVOID VirtualAddress, SIZE_T Size) {
    (void)VirtualAddress; (void)Size;
    return ERROR_SUCCESS;
}

VOID WINAPI RaiseFailFastException(PEXCEPTION_RECORD pExceptionRecord, PCONTEXT pContextRecord, DWORD dwFlags) {
    (void)pExceptionRecord; (void)pContextRecord; (void)dwFlags;
    TerminateProcess(GetCurrentProcess(), 0xC0000409);
    for(;;) Sleep(1000);
}

HRESULT WINAPI SetThreadDescription(HANDLE hThread, PCWSTR lpThreadDescription) {
    (void)hThread; (void)lpThreadDescription;
    return S_OK;
}

HANDLE WINAPI CreateFile2(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, DWORD dwCreationDisposition, LPCREATEFILE2_EXTENDED_PARAMETERS pCreateExParams) {
    LPSECURITY_ATTRIBUTES sa = NULL;
    HANDLE templ = NULL;
    DWORD attrs = FILE_ATTRIBUTE_NORMAL;
    DWORD flags = 0;
    if (pCreateExParams) {
        sa = pCreateExParams->lpSecurityAttributes;
        templ = pCreateExParams->hTemplateFile;
        attrs = pCreateExParams->dwFileAttributes;
        flags = pCreateExParams->dwFileFlags;
    }
    return CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, sa,
                       dwCreationDisposition, attrs | flags, templ);
}

DWORD WINAPI K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize) {
    typedef DWORD (WINAPI *GMF)(HANDLE, HMODULE, LPWSTR, DWORD);
    HMODULE psapi = LoadLibraryW(L"psapi.dll");
    GMF fn = NULL;
    if (!psapi) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    fn = (GMF)GetProcAddress(psapi, "GetModuleFileNameExW");
    if (!fn) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return 0;
    }
    return fn(hProcess, hModule, lpFilename, nSize);
}

ULONG WINAPI EventSetInformation(ULONGLONG RegHandle, ULONG InformationClass, PVOID EventInformation, ULONG InformationLength) {
    (void)RegHandle; (void)InformationClass; (void)EventInformation; (void)InformationLength;
    return ERROR_SUCCESS;
}

static int wcsicmp0(const WCHAR *a, const WCHAR *b) {
    while (*a && *b) {
        WCHAR ca = *a, cb = *b;
        if (ca >= L'A' && ca <= L'Z') ca += 32;
        if (cb >= L'A' && cb <= L'Z') cb += 32;
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)*a - (int)*b;
}

HMODULE WINAPI LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    typedef HMODULE (WINAPI *LLE)(LPCWSTR, HANDLE, DWORD);
    const DWORD search_flags = 0x00000100 | 0x00000200 | 0x00000400 | 0x00000800 | 0x00001000;
    HMODULE r;
    if (!g_real_lle) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }
    /* rex's renderer hardens its system-DLL loads with
     * LOAD_LIBRARY_SEARCH_SYSTEM32, which also defeats the application-dir
     * override we use to inject DXVK's d3d11.dll/dxgi.dll (vmvga and most
     * Win7-era drivers can't create the D3D11 device rex requires). For those
     * two DLLs, drop the search flags first so a local copy is picked up when
     * present; the system copy remains the fallback. */
    if (lpLibFileName && (dwFlags & 0x00000800)) {
        const WCHAR *base = lpLibFileName;
        const WCHAR *p;
        for (p = lpLibFileName; *p; p++) {
            if (*p == L'\\' || *p == L'/') base = p + 1;
        }
        if ((base[0] == L'd' || base[0] == L'D') &&
            ((wcsicmp0(base, L"d3d11.dll") == 0) || (wcsicmp0(base, L"dxgi.dll") == 0))) {
            r = g_real_lle(lpLibFileName, hFile, dwFlags & ~search_flags);
            if (r) return r;
        }
    }
    r = g_real_lle(lpLibFileName, hFile, dwFlags);
    if (!r && (dwFlags & search_flags)) {
        /* Win7 without KB2533623 rejects the LOAD_LIBRARY_SEARCH_* flags that
         * Go's runtime uses for every system DLL load. Retry without them. */
        r = g_real_lle(lpLibFileName, hFile, dwFlags & ~search_flags);
    }
    return r;
}



static void copy_bytes0(void *dst,const void *src,SIZE_T n){SIZE_T i;char*d=dst;const char*s=src;for(i=0;i<n;i++)d[i]=s[i];}
static int str_equal0(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int str_less0(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return (unsigned char)*a<(unsigned char)*b;}
static DWORD str_len0(const char*a){DWORD n=0;while(a[n])n++;return n;}


static BYTE *alloc_near(HMODULE k32, SIZE_T size);

static BYTE *g_thunkpool;
static DWORD g_thunkused;

static DWORD find_code_cave_and_write(HMODULE k32,void *target){
    PIMAGE_DOS_HEADER dos=(PIMAGE_DOS_HEADER)k32;PIMAGE_NT_HEADERS nt;
    DWORD si;BYTE *best=NULL;DWORD bestlen=0,bestbase=0;
    if(!k32||dos->e_magic!=IMAGE_DOS_SIGNATURE)return 0;
    nt=(PIMAGE_NT_HEADERS)((char*)k32+dos->e_lfanew);
    for(si=0;si<nt->FileHeader.NumberOfSections;si++){
        PIMAGE_SECTION_HEADER sec=IMAGE_FIRST_SECTION(nt)+si;
        if(!(sec->Characteristics&IMAGE_SCN_MEM_EXECUTE))continue;
        DWORD sz=sec->SizeOfRawData>sec->Misc.VirtualSize?sec->SizeOfRawData:sec->Misc.VirtualSize;
        BYTE *p=(BYTE*)k32+sec->VirtualAddress;DWORD i,cur=0,base=0;
        for(i=0;i<sz;i++){
            if(p[i]==0){if(cur==0)base=i;cur++;if(cur>bestlen){bestlen=cur;best=p+base;bestbase=base;}}
            else cur=0;
        }
    }
    if(bestlen>=12){
        DWORD old;BYTE code[12];DWORD_PTR t=(DWORD_PTR)target;
        code[0]=0x48;code[1]=0xb8;for(si=0;si<8;si++)code[2+si]=(BYTE)(t>>(si*8));code[10]=0xff;code[11]=0xe0;
        if(!VirtualProtect(best,12,PAGE_EXECUTE_READWRITE,&old))return 0;
        copy_bytes0(best,code,12);VirtualProtect(best,12,old,&old);
        return (DWORD)((ULONG_PTR)best-(ULONG_PTR)k32);
    }
    /* no zero-run in kernel32's executable sections (typical on Win7): fall
     * back to a thunk in a small RXW pool allocated near the module, like
     * extend_export_table does for its added-export trampolines. */
    {
        BYTE code[16];DWORD_PTR t=(DWORD_PTR)target;BYTE *slot;
        if(!g_thunkpool||g_thunkused+16>256){
            g_thunkpool=alloc_near(k32,256);
            g_thunkused=0;
            if(!g_thunkpool)return 0;
        }
        slot=g_thunkpool+g_thunkused;g_thunkused+=16;
        code[0]=0x48;code[1]=0xb8;for(si=0;si<8;si++)code[2+si]=(BYTE)(t>>(si*8));code[10]=0xff;code[11]=0xe0;
        copy_bytes0(slot,code,12);
        return (DWORD)((ULONG_PTR)slot-(ULONG_PTR)k32);
    }
}

/* Hook kernel32 exports in-place: rewrite the export function array entries
 * for existing names (the array is per-process copy-on-write). Added names are
 * served through the GetProcAddress hook because binary search requires sorted
 * tables and the new arrays cannot be placed reliably within 4GB of kernel32. */
typedef FARPROC (WINAPI *GPA_T)(HMODULE,LPCSTR);
static GPA_T g_real_gpa;
static void k32log2(const char *tag, DWORD a, DWORD b);
static void k32logw(const char *tag, DWORD a, LPCWSTR w);

FARPROC WINAPI hook_GetProcAddress(HMODULE mod, LPCSTR name) {
    HMODULE k32m=GetModuleHandleW(L"kernel32.dll");
    if (mod==k32m && ((ULONG_PTR)name>>16)) {
        if (!lstrcmpA(name,"CreatePseudoConsole")) return (FARPROC)CreatePseudoConsole;
        if (!lstrcmpA(name,"ClosePseudoConsole")) return (FARPROC)ClosePseudoConsole;
        if (!lstrcmpA(name,"ResizePseudoConsole")) return (FARPROC)ResizePseudoConsole;
    }
    return g_real_gpa(mod,name);
}

static PIMAGE_EXPORT_DIRECTORY mod_expdir(HMODULE m){
    PIMAGE_DOS_HEADER d=(PIMAGE_DOS_HEADER)m;
    PIMAGE_NT_HEADERS n=(PIMAGE_NT_HEADERS)((char*)m+d->e_lfanew);
    DWORD rva=n->OptionalHeader.DataDirectory[0].VirtualAddress;
    return rva?(PIMAGE_EXPORT_DIRECTORY)((char*)m+rva):NULL;
}
static void patch_export_entry(PIMAGE_EXPORT_DIRECTORY ed, HMODULE k32, const char *name, void *target) {
    DWORD *fnames=(DWORD*)((char*)k32+ed->AddressOfNames);
    WORD *fords=(WORD*)((char*)k32+ed->AddressOfNameOrdinals);
    DWORD *ffuncs=(DWORD*)((char*)k32+ed->AddressOfFunctions);
    DWORD i,old; DWORD rva;
    for(i=0;i<ed->NumberOfNames;i++){
        char *en=(char*)k32+fnames[i];
        if(str_equal0(en,name)){
            rva=find_code_cave_and_write(k32,target);
            if(!rva){k32log2("nocave",(DWORD)0,(DWORD)0);return;}
            if(!VirtualProtect(&ffuncs[fords[i]],4,PAGE_READWRITE,&old)){k32log2("nounprot",i,fords[i]);return;}
            ffuncs[fords[i]]=rva;
            VirtualProtect(&ffuncs[fords[i]],4,old,&old);
            k32log2("patched",(DWORD)(ULONG_PTR)target,rva);
            return;
        }
    }
}

static BYTE *alloc_near(HMODULE k32, SIZE_T size) {
    MEMORY_BASIC_INFORMATION mbi;
    PIMAGE_DOS_HEADER dos=(PIMAGE_DOS_HEADER)k32;
    PIMAGE_NT_HEADERS nt=(PIMAGE_NT_HEADERS)((char*)k32+dos->e_lfanew);
    BYTE *p=(BYTE*)k32+nt->OptionalHeader.SizeOfImage+0x10000;
    int guard=0;
    p=(BYTE*)(((ULONG_PTR)p+0xffff)&~(ULONG_PTR)0xffff);
    while(guard++<4096){
        if(!VirtualQuery(p,&mbi,sizeof(mbi)))return NULL;
        if((ULONG_PTR)(p-(BYTE*)k32)>0xf0000000)return NULL;
        if(mbi.State==MEM_FREE&&mbi.RegionSize>=size){
            BYTE *a=(BYTE*)VirtualAlloc(p,size,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
            if(a)return a;
        }
        p=(BYTE*)((ULONG_PTR)mbi.BaseAddress+mbi.RegionSize+0xffff);
        p=(BYTE*)((ULONG_PTR)p&~(ULONG_PTR)0xffff);
    }
    return NULL;
}

/* Win7 kernel32 genuinely lacks the pseudo-console exports, so overwriting
 * existing export entries cannot provide them: any caller holding the real
 * GetProcAddress (Go runtime bind at IAT load time, manual export walkers)
 * would still not find the name. Instead rebuild kernel32's export arrays in
 * memory allocated near the module, with the three names inserted at sorted
 * positions, then rewrite the 40-byte export directory header in place. Every
 * resolution path (real GetProcAddress, manual walkers, ordinals) then sees a
 * consistent enlarged table. */
static void extend_export_table(PIMAGE_EXPORT_DIRECTORY ed, HMODULE k32) {
    DWORD *ofnames=(DWORD*)((char*)k32+ed->AddressOfNames);
    WORD *ofords=(WORD*)((char*)k32+ed->AddressOfNameOrdinals);
    DWORD *offuncs=(DWORD*)((char*)k32+ed->AddressOfFunctions);
    DWORD nf=ed->NumberOfFunctions, nn=ed->NumberOfNames;
    static const char*newnm[3]={"ClosePseudoConsole","CreatePseudoConsole","ResizePseudoConsole"};
    void *newtg[3];
    DWORD i,old;
    int ni,nk,oi;
    BYTE *blk,*fp,*np2,*op,*tp,*sp;
    DWORD funcs_off,names_off,ords_off,thunk_off,str_off,rva_base;
    DWORD need;
    if(nf>60000||nn>60000)return;
    for(i=0;i<nn;i++){
        char *en=(char*)k32+ofnames[i];
        if(str_equal0(en,"CreatePseudoConsole")){k32log2("extend-skip",0,0);return;}
    }
    newtg[0]=(void*)ClosePseudoConsole;
    newtg[1]=(void*)CreatePseudoConsole;
    newtg[2]=(void*)ResizePseudoConsole;
    funcs_off=0;
    names_off=funcs_off+(nf+3)*4;
    ords_off=names_off+(nn+3)*4;
    thunk_off=(ords_off+(nn+3)*2+15)&~15;
    str_off=thunk_off+3*16;
    need=str_off+3*24;
    blk=alloc_near(k32,need);
    if(!blk){k32log2("extend-nomem",0,0);return;}
    rva_base=(DWORD)((ULONG_PTR)blk-(ULONG_PTR)k32);
    fp=blk+funcs_off; np2=blk+names_off; op=blk+ords_off; tp=blk+thunk_off; sp=blk+str_off;
    /* thunks: mov rax,target; jmp rax */
    for(nk=0;nk<3;nk++){
        BYTE *t=tp+nk*16;DWORD_PTR tv=(DWORD_PTR)newtg[nk];int b;
        t[0]=0x48;t[1]=0xb8;for(b=0;b<8;b++)t[2+b]=(BYTE)(tv>>(b*8));t[10]=0xff;t[11]=0xe0;
    }
    /* function table copy + append */
    for(i=0;i<nf;i++)((DWORD*)fp)[i]=offuncs[i];
    for(nk=0;nk<3;nk++)((DWORD*)fp)[nf+nk]=rva_base+thunk_off+nk*16;
    /* name table merge keeping sorted order */
    ni=0;oi=0;
    for(nk=0;nk<3;nk++){
        /* write string, remember rva via temp reuse of str area */
        DWORD l=str_len0(newnm[nk])+1;copy_bytes0(sp+nk*24,newnm[nk],l);
    }
    {
        DWORD out=0;int used[3]={0,0,0};
        DWORD total=nn+3;
        while((DWORD)out<total){
            /* pick smallest among next-old and remaining-new */
            const char*bestold=NULL;int bestk=-1;
            if((DWORD)ni<nn)bestold=(char*)k32+ofnames[ni];
            for(nk=0;nk<3;nk++)if(!used[nk]){bestk=nk;break;}
            if(bestk>=0){
                for(nk=0;nk<3;nk++)if(!used[nk]&&str_less0(newnm[nk],newnm[bestk]))bestk=nk;
            }
            if(bestold&&bestk>=0){
                if(str_less0(bestold,newnm[bestk]))bestk=-1;
            }
            if(bestk>=0){
                ((DWORD*)np2)[out]=rva_base+str_off+bestk*24;
                ((WORD*)op)[out]=(WORD)(nf+bestk);
                used[bestk]=1;
            }else{
                ((DWORD*)np2)[out]=ofnames[ni];
                ((WORD*)op)[out]=ofords[ni];
                ni++;
            }
            out++;
        }
    }
    /* rewrite the export directory header in place */
    {
        IMAGE_EXPORT_DIRECTORY ned=*ed;
        ned.AddressOfFunctions=rva_base+funcs_off;
        ned.AddressOfNames=rva_base+names_off;
        ned.AddressOfNameOrdinals=rva_base+ords_off;
        ned.NumberOfFunctions=nf+3;
        ned.NumberOfNames=nn+3;
        if(!VirtualProtect(ed,sizeof(ned),PAGE_READWRITE,&old)){k32log2("extend-nounprot",0,0);return;}
        copy_bytes0(ed,&ned,sizeof(ned));
        VirtualProtect(ed,sizeof(ned),old,&old);
        k32log2("extended",nn+3,nf+3);
    }
}

/* ==== rex pipe traffic tracer (diagnostic, Win7 prompt-forwarding bug) ====
 * Tracks handles whose pipe name contains "rex" (covers rex-ssh-askpass-* and
 * the server pipes) and logs open/connect/read/write/close events with small
 * data dumps to %TEMP%\rexpipe.log. Write buffers are valid at call time even
 * for overlapped writes; reads are only dumped when they complete synchronously. */
typedef HANDLE (WINAPI *CFW_T)(LPCWSTR,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE);
typedef HANDLE (WINAPI *CNP_T)(LPCWSTR,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPSECURITY_ATTRIBUTES);
typedef BOOL (WINAPI *RW_T)(HANDLE,LPVOID,DWORD,LPDWORD,LPOVERLAPPED);
typedef BOOL (WINAPI *CNNT_T)(HANDLE,LPOVERLAPPED);
typedef BOOL (WINAPI *CLH_T)(HANDLE);
typedef BOOL (WINAPI *WNW_T)(LPCWSTR,DWORD);
typedef BOOL (WINAPI *TNP_T)(HANDLE,LPVOID,DWORD,LPVOID,DWORD,LPDWORD,LPOVERLAPPED);
typedef BOOL (WINAPI *DNP_T)(HANDLE);
static CFW_T g_real_cfw;
static CNP_T g_real_cnp;
static RW_T g_real_rf, g_real_wf;
static CNNT_T g_real_cnnt;
static CLH_T g_real_clh;
static WNW_T g_real_wnw;
static TNP_T g_real_tnp;
static DNP_T g_real_dnp;

typedef HANDLE (WINAPI *CICP_T)(HANDLE,HANDLE,ULONG_PTR,DWORD);
typedef BOOL (WINAPI *GQCS_T)(HANDLE,LPDWORD,PULONG_PTR,LPOVERLAPPED*,DWORD);
typedef BOOL (WINAPI *GQCSEX_T)(HANDLE,void*,DWORD,LPDWORD,DWORD,BOOL);
static CICP_T g_real_cicp;
static GQCS_T g_real_gqcs;
static GQCSEX_T g_real_gqcsex;
typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *NTCNPF_T)(PHANDLE,DWORD,PVOID,PVOID,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,PVOID);
static NTCNPF_T g_real_ntcnpf;
typedef NTSTATUS (NTAPI *NTRF_T)(HANDLE,HANDLE,PVOID,PVOID,PVOID,PVOID,DWORD,PVOID,PVOID);
typedef NTSTATUS (NTAPI *NTWF_T)(HANDLE,HANDLE,PVOID,PVOID,PVOID,const void*,DWORD,PVOID,PVOID);
typedef NTSTATUS (NTAPI *NTFSCTL_T)(HANDLE,HANDLE,PVOID,PVOID,PVOID,DWORD,PVOID,DWORD,PVOID,DWORD);
typedef NTSTATUS (NTAPI *NTWFSO_T)(HANDLE,BOOL,PVOID);
static NTRF_T g_real_ntrf;
static NTWF_T g_real_ntwf;
static NTFSCTL_T g_real_ntfsctl;
static NTWFSO_T g_real_ntwfso;
typedef NTSTATUS (NTAPI *NTWFMO_T)(DWORD,PHANDLE,DWORD,BOOL,PVOID);
typedef NTSTATUS (NTAPI *NTDE_T)(BOOL,PVOID);
static NTWFMO_T g_real_ntwfmo;
typedef NTSTATUS (NTAPI *NTDIOCF_T)(HANDLE,HANDLE,PVOID,PVOID,PVOID,DWORD,PVOID,DWORD,PVOID,DWORD);
static NTDIOCF_T g_real_ntdiocf;
typedef BOOL (WINAPI *DIOCTL_T)(HANDLE,DWORD,PVOID,DWORD,PVOID,DWORD,LPDWORD,LPOVERLAPPED);
static DIOCTL_T g_real_dioctl;
static NTDE_T g_real_ntde;
static DWORD g_wlogcnt;

#define PTRACK_MAX 96
static HANDLE g_ptrack[PTRACK_MAX];

static int g_trace_on=-1;
static int trace_on(void){
    if(g_trace_on<0){char b[8];DWORD n=GetEnvironmentVariableA("REXTRACE",b,sizeof(b));g_trace_on=(n>0&&b[0]=='1')?1:0;}
    return g_trace_on;
}
static void plog(const char *tag, HANDLE h, const void *data, DWORD len) {
    if(!trace_on())return;
    char path[MAX_PATH], buf[420];
    HANDLE hf; DWORD n, pos=0, i; const unsigned char *d=(const unsigned char*)data;
    static const char hexd[]="0123456789abcdef";
    DWORD pid=GetCurrentProcessId();
    DWORD savedle=GetLastError();
    n=GetTempPathA(MAX_PATH-30,path); if(!n||n>=MAX_PATH-30){SetLastError(savedle);return;}
    lstrcatA(path,"rexpipe.log");
    hf=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(hf==INVALID_HANDLE_VALUE){SetLastError(savedle);return;}
    SetFilePointer(hf,0,NULL,FILE_END);
    /* pid tag */
    buf[pos++]='[';
    {   DWORD t=pid; char tmp[12]; int tc=0;
        if(!t)tmp[tc++]='0';
        while(t){tmp[tc++]=(char)('0'+t%10);t/=10;}
        while(tc)buf[pos++]=tmp[--tc];
    }
    buf[pos++]=']';buf[pos++]=' ';
    for(i=0;tag[i]&&pos<200;i++)buf[pos++]=tag[i];
    buf[pos++]=' ';
    /* handle hex */
    {   ULONG_PTR hv=(ULONG_PTR)h; int started=0;
        for(i=0;i<8;i++){int nib=(int)((hv>>( (7-i)*4 ))&15);
            if(nib||started||i==7){buf[pos++]=hexd[nib];started=1;}
        }
    }
    if(data&&len){
        DWORD k=len>160?160:len;
        buf[pos++]=' ';buf[pos++]='(';
        {   DWORD t=len; char tmp[12]; int tc=0;
            if(!t)tmp[tc++]='0';
            while(t){tmp[tc++]=(char)('0'+t%10);t/=10;}
            while(tc)buf[pos++]=tmp[--tc];
        }
        buf[pos++]=')';buf[pos++]=' ';
        for(i=0;i<k&&pos<400;i++){
            unsigned char c=d[i];
            buf[pos++]=(c>=32&&c<127)?(char)c:'.';
        }
    }
    buf[pos++]='\r';buf[pos++]='\n';
    WriteFile(hf,buf,pos,&n,NULL);
    CloseHandle(hf);
    SetLastError(savedle);
}

static int wname_has_pipeword(LPCWSTR w) {
    DWORD i; WCHAR c;
    if(!w)return 0;
    for(i=0;w[i];i++){
        c=w[i];
        if(c>=65&&c<=90)c=(WCHAR)(c+32);
        if(c==112){
            WCHAR c2=w[i+1],c3=w[i+2],c4=w[i+3];
            if(c2>=65&&c2<=90)c2=(WCHAR)(c2+32);
            if(c3>=65&&c3<=90)c3=(WCHAR)(c3+32);
            if(c4>=65&&c4<=90)c4=(WCHAR)(c4+32);
            if(c2==105&&c3==112&&c4==101)return 1;
        }
    }
    return 0;
}
static int wname_has_rex(LPCWSTR w) {
    if(!wname_has_pipeword(w))return 0;
    /* case-insensitive scan for "rex" anywhere in the pipe path */
    WCHAR c; DWORD i;
    if(!w)return 0;
    for(i=0;w[i];i++){
        c=w[i];
        if(c>='A'&&c<='Z')c=(WCHAR)(c+32);
        if(c=='r'){
            WCHAR c2=w[i+1],c3=w[i+2];
            if(c2>='A'&&c2<='Z')c2=(WCHAR)(c2+32);
            if(c3>='A'&&c3<='Z')c3=(WCHAR)(c3+32);
            if(c2=='e'&&c3=='x')return 1;
        }
    }
    return 0;
}

static void w2a(LPCWSTR w, char *out, DWORD cap) {
    DWORD i=0;
    if(!cap)return;
    while(w&&w[i]&&i<cap-1){WCHAR c=w[i];out[i]=(c>=32&&c<127)?(char)c:'.';i++;}
    out[i]=0;
}

static void ptrack_add(HANDLE h) {
    int i;
    EnterCriticalSection(&g_ptrack_lock);
    for(i=0;i<PTRACK_MAX;i++)if(g_ptrack[i]==h){LeaveCriticalSection(&g_ptrack_lock);return;}
    for(i=0;i<PTRACK_MAX;i++)if(!g_ptrack[i]){g_ptrack[i]=h;break;}
    LeaveCriticalSection(&g_ptrack_lock);
}
static int ptrack_has(HANDLE h) {
    int i,found=0;
    EnterCriticalSection(&g_ptrack_lock);
    for(i=0;i<PTRACK_MAX;i++)if(g_ptrack[i]==h){found=1;break;}
    LeaveCriticalSection(&g_ptrack_lock);
    return found;
}
static void ptrack_del(HANDLE h) {
    int i;
    EnterCriticalSection(&g_ptrack_lock);
    for(i=0;i<PTRACK_MAX;i++)if(g_ptrack[i]==h){g_ptrack[i]=NULL;break;}
    LeaveCriticalSection(&g_ptrack_lock);
}

HANDLE WINAPI hook_CreateFileW(LPCWSTR name,DWORD acc,DWORD share,LPSECURITY_ATTRIBUTES sa,DWORD disp,DWORD fl,HANDLE tpl) {
    HANDLE h=g_real_cfw(name,acc,share,sa,disp,fl,tpl);
    if(wname_has_rex(name)){
        char nm[160];
        DWORD le=GetLastError();
        w2a(name,nm,sizeof(nm));
        plog(h!=INVALID_HANDLE_VALUE?"cf-open":"cf-fail",h,nm,(DWORD)lstrlenA(nm));
        if(h==INVALID_HANDLE_VALUE)plog("cf-err",(HANDLE)(ULONG_PTR)le,NULL,0);
        if(h!=INVALID_HANDLE_VALUE)ptrack_add(h);
        SetLastError(le);
    }
    return h;
}
HANDLE WINAPI hook_CreateNamedPipeW(LPCWSTR name,DWORD om,DWORD pm,DWORD inst,DWORD out,DWORD in,DWORD tmo,LPSECURITY_ATTRIBUTES sa) {
    HANDLE h=g_real_cnp(name,om,pm,inst,out,in,tmo,sa);
    if(wname_has_rex(name)){
        char nm[160];
        w2a(name,nm,sizeof(nm));
        plog(h!=INVALID_HANDLE_VALUE?"cnp-create":"cnp-fail",h,nm,(DWORD)lstrlenA(nm));
        if(h!=INVALID_HANDLE_VALUE)ptrack_add(h);
    }
    return h;
}
static int trk_auto(HANDLE h){
    if(ptrack_has(h))return 1;
    if(GetFileType(h)==FILE_TYPE_PIPE){ptrack_add(h);plog("pipe-auto",h,NULL,0);return 1;}
    return 0;
}
BOOL WINAPI hook_ReadFile(HANDLE h,LPVOID buf,DWORD n,LPDWORD rd,LPOVERLAPPED ov) {
    BOOL r; int tr=trk_auto(h);
    if(!tr)return g_real_rf(h,buf,n,rd,ov);
    r=g_real_rf(h,buf,n,rd,ov);
    if(r&&rd&&*rd)plog("rd-sync",h,buf,*rd);
    else if(!r&&GetLastError()==ERROR_IO_PENDING)plog("rd-pend",h,NULL,0);
    else if(!r)plog("rd-err",(HANDLE)(ULONG_PTR)GetLastError(),NULL,0);
    return r;
}
BOOL WINAPI hook_WriteFile(HANDLE h,LPCVOID buf,DWORD n,LPDWORD wr,LPOVERLAPPED ov) {
    int tr=trk_auto(h);
    BOOL r;
    if(tr)plog(ov?"wr-ovl":"wr",h,buf,n);
    r=g_real_wf(h,(LPVOID)buf,n,wr,ov);
    if(tr&&!r)plog("wr-err",(HANDLE)(ULONG_PTR)GetLastError(),NULL,0);
    return r;
}
BOOL WINAPI hook_ConnectNamedPipe(HANDLE h,LPOVERLAPPED ov) {
    BOOL r=g_real_cnnt(h,ov);
    DWORD le=GetLastError();
    if(GetFileType(h)==FILE_TYPE_PIPE)plog(r?"cnn-ok":"cnn-wait",h,NULL,le);
    return r;
}
NTSTATUS NTAPI hook_NtCreateNamedPipeFile(PHANDLE ph,DWORD acc,PVOID oa,PVOID iosb,DWORD share,DWORD cd,DWORD co,DWORD piptype,DWORD rmode,DWORD cmode,DWORD maxinst,DWORD inq,DWORD outq,PVOID defto){
    NTSTATUS r;
    if(acc==0x00100000&&oa){
        typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } US;
        typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; } OA;
        OA *o=(OA*)oa;
        if(o->ObjectName&&o->ObjectName->Buffer){
            int isrex=0; int i;
            for(i=0;i+2<(int)(o->ObjectName->Length/2);i++){
                if((o->ObjectName->Buffer[i]=='r'||o->ObjectName->Buffer[i]=='R')&&
                   (o->ObjectName->Buffer[i+1]=='e'||o->ObjectName->Buffer[i+1]=='E')&&
                   (o->ObjectName->Buffer[i+2]=='x'||o->ObjectName->Buffer[i+2]=='X')){isrex=1;break;}
            }
            if(isrex){
                plog("ntcnpf-syncinst",NULL,NULL,0);
                if(cd==2){
                    /* Win7 client attaches to first (never-accepted) instance;
                       occupy it so clients land on rex's accept instance. */
                    NTSTATUS rr=g_real_ntcnpf?g_real_ntcnpf(ph,acc,oa,iosb,share,cd,co,piptype,rmode,cmode,maxinst,inq,outq,defto):0xC0000001;
                    if(rr==0){
                        WCHAR cp[300]; int i=0,j;
                        const WCHAR *nm=o->ObjectName->Buffer;
                        int nl=o->ObjectName->Length/2;
                        /* \??\pipe\X -> \.\pipe\X : skip leading \??\, prefix \.\ */
                        cp[i++]=92;cp[i++]=92;cp[i++]='.';cp[i++]=92;
                        for(j=0;j<nl&&i<290;j++){
                            if(j<4){continue;} /* skip \??\ */
                            cp[i++]=nm[j];
                        }
                        cp[i]=0;
                        { HANDLE dc=g_real_cfw?g_real_cfw(cp,0x80000000|0x40000000,0,NULL,3,0,NULL):CreateFileW(cp,0x80000000|0x40000000,0,NULL,3,0,NULL);
                          if(dc!=INVALID_HANDLE_VALUE){CloseHandle(dc);plog("occupy-ok",NULL,NULL,0);}
                          else plog("occupy-fail",(HANDLE)(ULONG_PTR)GetLastError(),NULL,0); }
                        plog("ntcnpf-ok",(HANDLE)(ULONG_PTR)*ph,NULL,0);
                    }
                    return rr;
                }
            }
        }
    }
    r=g_real_ntcnpf?g_real_ntcnpf(ph,acc,oa,iosb,share,cd,co,piptype,rmode,cmode,maxinst,inq,outq,defto):0xC0000001;
    { char st[16]; const char *hx="0123456789abcdef"; int i;
      for(i=0;i<8;i++)st[i]=hx[(((DWORD)r)>>((7-i)*4))&15];
      st[8]=0;
      { char nm[140]; nm[0]=0;
        if(oa){ 
          typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } US;
          typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; } OA;
          OA *o=(OA*)oa;
          if(o->ObjectName&&o->ObjectName->Buffer){
            int i; DWORD ml=o->ObjectName->Length/2; if(ml>130)ml=130;
            for(i=0;i<(int)ml;i++){ WCHAR wc=o->ObjectName->Buffer[i]; nm[i]=(wc<128)?(char)wc:'?'; }
            nm[ml<130?ml:130]=0;
          }
        }
        plog("ntcnpf-name",NULL,nm,(DWORD)lstrlenA(nm));
      }
      plog("ntcnpf",(HANDLE)(ULONG_PTR)(DWORD)r,st,8);
      if(r==0&&ph){plog("ntcnpf-ok",(HANDLE)(ULONG_PTR)*ph,NULL,0);ptrack_add((HANDLE)(ULONG_PTR)*ph);}
      { char pb[110]; const char *hx="0123456789abcdef"; DWORD v[10]={acc,share,cd,co,piptype,rmode,cmode,maxinst,inq,outq}; int i,j,p=0;
        for(j=0;j<10;j++){ for(i=0;i<8;i++)pb[p++]=hx[(v[j]>>((7-i)*4))&15]; pb[p++]=' '; }
        pb[p]=0; plog("ntcnpf-cfg",NULL,pb,p); }
    }
    return r;
}
static int nt_is_pipe_handle(HANDLE h){return GetFileType(h)==FILE_TYPE_PIPE;}
NTSTATUS NTAPI hook_NtReadFile(HANDLE h,HANDLE ev,PVOID apc,PVOID ctx,PVOID iosb,PVOID buf,DWORD len,PVOID off,PVOID key){
    NTSTATUS r=g_real_ntrf?g_real_ntrf(h,ev,apc,ctx,iosb,buf,len,off,key):0xC0000001;
    if(nt_is_pipe_handle(h))plog("ntrd",h,NULL,(DWORD)r);
    return r;
}
NTSTATUS NTAPI hook_NtWriteFile(HANDLE h,HANDLE ev,PVOID apc,PVOID ctx,PVOID iosb,const void* buf,DWORD len,PVOID off,PVOID key){
    NTSTATUS r=g_real_ntwf?g_real_ntwf(h,ev,apc,ctx,iosb,buf,len,off,key):0xC0000001;
    if(nt_is_pipe_handle(h))plog("ntwr",h,buf,len>0&&len<80?len:80);
    return r;
}
NTSTATUS NTAPI hook_NtFsControlFile(HANDLE h,HANDLE ev,PVOID apc,PVOID ctx,PVOID iosb,DWORD code,PVOID inb,DWORD inlen,PVOID outb,DWORD outlen){
    NTSTATUS r=g_real_ntfsctl?g_real_ntfsctl(h,ev,apc,ctx,iosb,code,inb,inlen,outb,outlen):0xC0000001;
    if(nt_is_pipe_handle(h))plog("ntfsctl",h,NULL,code);
    return r;
}
NTSTATUS NTAPI hook_NtWaitForSingleObject(HANDLE h,BOOL alertable,PVOID timeout){
    NTSTATUS r=g_real_ntwfso(h,alertable,timeout);
    if(g_wlogcnt<400&&nt_is_pipe_handle(h))plog("ntwait-pipe",h,NULL,(DWORD)r);
    return r;
}
NTSTATUS NTAPI hook_NtWaitForMultipleObjects(DWORD n,PHANDLE hs,DWORD wtype,BOOL alertable,PVOID timeout){
    NTSTATUS r;
    if(g_wlogcnt++<800){DWORD i;for(i=0;i<n&&i<6;i++)if(nt_is_pipe_handle(hs[i]))plog("ntwaitmo-pipe",hs[i],NULL,wtype);}
    r=g_real_ntwfmo(n,hs,wtype,alertable,timeout);
    return r;
}
BOOL WINAPI hook_DeviceIoControl(HANDLE h,DWORD code,PVOID in,DWORD nin,PVOID out,DWORD nout,LPDWORD rd,LPOVERLAPPED ov){
    BOOL r=g_real_dioctl?g_real_dioctl(h,code,in,nin,out,nout,rd,ov):FALSE;
    if(GetFileType(h)==FILE_TYPE_PIPE){char cb[12];DWORD e=GetLastError();const char *hx="0123456789abcdef";int i;for(i=0;i<8;i++)cb[i]=hx[(code>>((7-i)*4))&15];cb[8]=0;plog("dioctl",h,cb,8);if(e)plog("dioctl-err",h,NULL,e);}
    return r;
}
NTSTATUS NTAPI hook_NtDeviceIoControlFile(HANDLE h,HANDLE ev,PVOID apc,PVOID ctx,PVOID iosb,DWORD code,PVOID inb,DWORD inlen,PVOID outb,DWORD outlen){
    NTSTATUS r=g_real_ntdiocf?g_real_ntdiocf(h,ev,apc,ctx,iosb,code,inb,inlen,outb,outlen):0xC0000001;
    if(nt_is_pipe_handle(h))plog("ntdiocf",h,NULL,code);
    return r;
}
HANDLE WINAPI hook_CreateIoCompletionPort(HANDLE fh,HANDLE ecp,ULONG_PTR key,DWORD nthreads){
    HANDLE r=g_real_cicp?g_real_cicp(fh,ecp,key,nthreads):NULL;
    if(fh!=NULL&&fh!=INVALID_HANDLE_VALUE)plog("iocp-assoc",fh,NULL,key);
    else plog("iocp-create",r,NULL,nthreads);
    return r;
}
BOOL WINAPI hook_GetQueuedCompletionStatus(HANDLE cp,LPDWORD nbytes,PULONG_PTR key,LPOVERLAPPED *ov,DWORD ms){
    BOOL r=g_real_gqcs(cp,nbytes,key,ov,ms);
    if(r&&ov&&*ov)plog("gqcs-ev",(HANDLE)cp,NULL,nbytes?*nbytes:0);
    else if(!r){DWORD le=GetLastError();if(le!=WAIT_TIMEOUT)plog("gqcs-err",(HANDLE)(ULONG_PTR)le,NULL,0);}
    return r;
}
BOOL WINAPI hook_CloseHandle(HANDLE h) {
    if(ptrack_has(h)){plog("close",h,NULL,0);ptrack_del(h);}
    return g_real_clh(h);
}
BOOL WINAPI hook_WaitNamedPipeW(LPCWSTR name,DWORD tmo) {
    BOOL r=g_real_wnw(name,tmo);
    if(wname_has_rex(name))plog(r?"wnp-ok":"wnp-fail",(HANDLE)(ULONG_PTR)GetLastError(),NULL,0);
    return r;
}
BOOL WINAPI hook_TransactNamedPipe(HANDLE h,LPVOID in,DWORD nin,LPVOID out,DWORD nout,LPDWORD rd,LPOVERLAPPED ov) {
    int tr=ptrack_has(h);
    BOOL r;
    if(tr)plog("tnp-in",h,in,nin);
    r=g_real_tnp(h,in,nin,out,nout,rd,ov);
    if(tr&&r&&rd&&*rd)plog("tnp-out",h,out,*rd);
    return r;
}
BOOL WINAPI hook_DisconnectNamedPipe(HANDLE h) {
    if(ptrack_has(h))plog("disc",h,NULL,0);
    return g_real_dnp(h);
}

/* Win7 anonymous pipes (CreatePipe) do not support overlapped I/O the way
 * Windows 8+ does. Microsoft's OpenSSH client drives stdin/stdout with
 * overlapped reads/writes, so over a plain CreatePipe pipe on Win7 the reads
 * complete instantly with garbage/zero byte counts and ssh can never bridge
 * rex's dial-stdio channel. Replace CreatePipe with an overlapped-capable
 * pipe built from an (auto-uniquely-named) named pipe pair: both ends are
 * opened with FILE_FLAG_OVERLAPPED, which is a strict superset of the
 * synchronous semantics callers expect. */
typedef BOOL (WINAPI *CP_T)(PHANDLE,PHANDLE,LPSECURITY_ATTRIBUTES,DWORD);
static CP_T g_real_cp;
static volatile long g_cp_seq;
BOOL WINAPI hook_CreatePipe(PHANDLE pr, PHANDLE pw, LPSECURITY_ATTRIBUTES sa, DWORD size) {
    WCHAR nm[96];
    static const WCHAR hex[] = L"0123456789abcdef";
    DWORD pid = GetCurrentProcessId();
    long seq = InterlockedIncrement(&g_cp_seq);
    int i;
    DWORD bufsz;
    HANDLE hs, cw;
    static const WCHAR pre[] = L"\\\\.\\pipe\\k32cp";
    int base;
    for(i=0;pre[i];i++)nm[i]=pre[i];
    base=i;
    for(i=0;i<8;i++)nm[base+i]=hex[(pid>>(28-i*4))&15];
    nm[base+8]=L'-';
    for(i=0;i<8;i++)nm[base+9+i]=hex[((DWORD)seq>>(28-i*4))&15];
    nm[base+17]=0;
    bufsz=size?size:4096;
    hs=CreateNamedPipeW(nm,PIPE_ACCESS_INBOUND|FILE_FLAG_OVERLAPPED,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,bufsz,bufsz,0,sa);
    if(hs==INVALID_HANDLE_VALUE)goto fallback;
    cw=(g_real_cfw?g_real_cfw:CreateFileW)(nm,GENERIC_WRITE,0,sa,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,NULL);
    if(cw==INVALID_HANDLE_VALUE){CloseHandle(hs);goto fallback;}
    *pr=hs;*pw=cw;
    plog("cp-ovl",hs,cw,0);
    return TRUE;
fallback:
    if(g_real_cp)return g_real_cp(pr,pw,sa,size);
    SetLastError(ERROR_INVALID_FUNCTION);
    return FALSE;
}


/* rex's startup self-materialization renames the running executables aside
 * (rex.exe.old-<timestamp>) and then fails to rewrite them on Win7, leaving
 * no rex.exe on disk. The payload it tries to write is byte-identical to the
 * running image, so blocking the rename is a faithful no-op. It also stops
 * background self-update from installing a Win10-only upstream build. */
typedef BOOL (WINAPI *MFE_T)(LPCWSTR,LPCWSTR,DWORD);
static MFE_T g_real_mfe;
static WCHAR g_exedir[520];
static DWORD g_exedirlen;

static BOOL WINAPI hook_MoveFileExW(LPCWSTR src, LPCWSTR dst, DWORD flags) {
    /* Only block the self-overwrite of the main executables in the install
     * root (same directory as the running exe): those renames always target
     * a running, locked image whose rewrite then fails on Win7, deleting
     * rex.exe entirely. Subdirectory payloads (bin\\rex.exe etc.) swap fine
     * and must pass through so rex can materialize them. */
    if (src && dst && g_real_mfe && g_exedirlen) {
        DWORD i;
        int inroot = 1;
        for (i = 0; i < g_exedirlen; i++) {
            WCHAR a = src[i], b = g_exedir[i];
            if (!a) { inroot = 0; break; }
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
            if (a != b) { inroot = 0; break; }
        }
        if (inroot) {
            const WCHAR *rest = src + g_exedirlen;
            /* must be directly in the root: no further path separator */
            if (*rest && rest[0] != L'\\' && rest[0] != L'/') inroot = 0;
            else {
                const WCHAR *base = (*rest) ? rest + 1 : rest;
                const WCHAR *p;
                int nsep = 1;
                for (p = base; *p; p++) {
                    if (*p == L'\\' || *p == L'/') { nsep = 0; break; }
                }
                if (!nsep || !*base) inroot = 0;
                else if ((wcsicmp0(base, L"rex.exe") == 0) || (wcsicmp0(base, L"rexapp.exe") == 0)) {
                    const WCHAR *d;
                    for (d = dst; d[0] && d[4]; d++) {
                        if (d[0] == L'.' &&
                            (d[1] == L'o' || d[1] == L'O') &&
                            (d[2] == L'l' || d[2] == L'L') &&
                            (d[3] == L'd' || d[3] == L'D') &&
                            d[4] == L'-') {
                            SetLastError(ERROR_ACCESS_DENIED);
                            return FALSE;
                        }
                    }
                }
            }
        }
    }
    return g_real_mfe(src, dst, flags);
}

/* The export-table patch only reaches late resolution paths (GetProcAddress,
 * manual walkers). The main exe and its static-import DLLs already bound
 * their IAT entries before this shim's init ran, so rewrite every IAT slot
 * that points at the real kernel32 function across all loaded modules. */
typedef BOOL (WINAPI *EPM_T)(HANDLE,HMODULE*,DWORD,DWORD*);
static void iat_hook_k32(const char *apiname, void *realfn, void *hookfn) {
    HMODULE mods[256]; DWORD need = 0, mi;
    HMODULE psapi; EPM_T epm;
    psapi = LoadLibraryW(L"psapi.dll");
    if (!psapi) return;
    epm = (EPM_T)GetProcAddress(psapi, "EnumProcessModules");
    if (!epm) return;
    if (!epm((HANDLE)-1, mods, sizeof(mods), &need)) return;
    for (mi = 0; mi < need / sizeof(HMODULE) && mi < 256; mi++) {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)mods[mi];
        PIMAGE_NT_HEADERS nt; PIMAGE_IMPORT_DESCRIPTOR id;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        nt = (PIMAGE_NT_HEADERS)((char *)mods[mi] + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
        {
            DWORD irva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            if (!irva) continue;
            id = (PIMAGE_IMPORT_DESCRIPTOR)((char *)mods[mi] + irva);
        }
        for (; id->Name; id++) {
            PIMAGE_THUNK_DATA iat = (PIMAGE_THUNK_DATA)((char *)mods[mi] + id->FirstThunk);
            for (; iat->u1.Function; iat++) {
                if (iat->u1.Function == (ULONG_PTR)realfn) {
                    DWORD oldp;
                    if (VirtualProtect(&iat->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &oldp)) {
                        iat->u1.Function = (ULONG_PTR)hookfn;
                        VirtualProtect(&iat->u1.Function, sizeof(ULONG_PTR), oldp, &oldp);
                    }
                }
            }
        }
    }
}

static void install_hooks(void) {
    HMODULE k32=GetModuleHandleW(L"kernel32.dll");
    PIMAGE_DOS_HEADER dos=(PIMAGE_DOS_HEADER)k32;
    PIMAGE_NT_HEADERS nt; PIMAGE_EXPORT_DIRECTORY ed; DWORD er;
    if(!k32||dos->e_magic!=IMAGE_DOS_SIGNATURE)return;
    g_real_cpw=(CPW_T)GetProcAddress(k32,"CreateProcessW");
    g_real_upta=(UPTA_T)GetProcAddress(k32,"UpdateProcThreadAttribute");
    g_real_gpa=(GPA_T)GetProcAddress(k32,"GetProcAddress");
    g_real_lle=(LLE_T)GetProcAddress(k32,"LoadLibraryExW");
    g_real_mfe=(MFE_T)GetProcAddress(k32,"MoveFileExW");
    {
        WCHAR exebuf[520]; DWORD n = GetModuleFileNameW(NULL, exebuf, 500);
        if (n && n < 500) {
            DWORD k = n;
            while (k && exebuf[k-1] != L'\\' && exebuf[k-1] != L'/') k--;
            if (k && k < 510) {
                DWORD j;
                for (j = 0; j < k - 1; j++) g_exedir[j] = exebuf[j];
                g_exedir[k-1] = 0;
                g_exedirlen = k - 1;
            }
        }
    }
    g_real_cfw=(CFW_T)GetProcAddress(k32,"CreateFileW");
    g_real_cnp=(CNP_T)GetProcAddress(k32,"CreateNamedPipeW");
    g_real_rf=(RW_T)GetProcAddress(k32,"ReadFile");
    g_real_wf=(RW_T)GetProcAddress(k32,"WriteFile");
    g_real_cnnt=(CNNT_T)GetProcAddress(k32,"ConnectNamedPipe");
    g_real_clh=(CLH_T)GetProcAddress(k32,"CloseHandle");
    g_real_wnw=(WNW_T)GetProcAddress(k32,"WaitNamedPipeW");
    g_real_tnp=(TNP_T)GetProcAddress(k32,"TransactNamedPipe");
    g_real_dnp=(DNP_T)GetProcAddress(k32,"DisconnectNamedPipe");
    if(!g_real_gpa)return;
    nt=(PIMAGE_NT_HEADERS)((char*)k32+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE)return;
    er=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if(!er)return; ed=(PIMAGE_EXPORT_DIRECTORY)((char*)k32+er);
    extend_export_table(ed,k32);
    patch_export_entry(ed,k32,"CreateProcessW",(void*)CreateProcessW);
    patch_export_entry(ed,k32,"UpdateProcThreadAttribute",(void*)UpdateProcThreadAttribute);
    patch_export_entry(ed,k32,"GetProcAddress",(void*)hook_GetProcAddress);
    patch_export_entry(ed,k32,"LoadLibraryExW",(void*)LoadLibraryExW);
    patch_export_entry(ed,k32,"MoveFileExW",(void*)hook_MoveFileExW);
    if (g_real_mfe) iat_hook_k32("MoveFileExW",(void*)g_real_mfe,(void*)hook_MoveFileExW);
    g_real_cp=(CP_T)GetProcAddress(k32,"CreatePipe");
    patch_export_entry(ed,k32,"CreatePipe",(void*)hook_CreatePipe);
    if(trace_on()){
    patch_export_entry(ed,k32,"CreateFileW",(void*)hook_CreateFileW);
    patch_export_entry(ed,k32,"CreateNamedPipeW",(void*)hook_CreateNamedPipeW);
    patch_export_entry(ed,k32,"ReadFile",(void*)hook_ReadFile);
    patch_export_entry(ed,k32,"WriteFile",(void*)hook_WriteFile);
    patch_export_entry(ed,k32,"ConnectNamedPipe",(void*)hook_ConnectNamedPipe);
    patch_export_entry(ed,k32,"CloseHandle",(void*)hook_CloseHandle);
    patch_export_entry(ed,k32,"WaitNamedPipeW",(void*)hook_WaitNamedPipeW);
    patch_export_entry(ed,k32,"TransactNamedPipe",(void*)hook_TransactNamedPipe);
    patch_export_entry(ed,k32,"DisconnectNamedPipe",(void*)hook_DisconnectNamedPipe);
    }
          g_real_dioctl=(DIOCTL_T)GetProcAddress(k32,"DeviceIoControl");
          if(g_real_dioctl&&trace_on())patch_export_entry(ed,k32,"DeviceIoControl",(void*)hook_DeviceIoControl);
    { HMODULE k32h=GetModuleHandleW(L"kernel32.dll");
      g_real_cicp=(CICP_T)GetProcAddress(k32h,"CreateIoCompletionPort");
      g_real_gqcs=(GQCS_T)GetProcAddress(k32h,"GetQueuedCompletionStatus");
      g_real_gqcsex=(GQCSEX_T)GetProcAddress(k32h,"GetQueuedCompletionStatusEx");
      if(trace_on()){
      patch_export_entry(ed,k32,"CreateIoCompletionPort",(void*)hook_CreateIoCompletionPort);
      patch_export_entry(ed,k32,"GetQueuedCompletionStatus",(void*)hook_GetQueuedCompletionStatus); }
      { HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt){ g_real_ntcnpf=(NTCNPF_T)GetProcAddress(nt,"NtCreateNamedPipeFile");
          if(g_real_ntcnpf)patch_export_entry(mod_expdir(nt),nt,"NtCreateNamedPipeFile",(void*)hook_NtCreateNamedPipeFile);
          if(trace_on()){
          g_real_ntrf=(NTRF_T)GetProcAddress(nt,"NtReadFile");
          g_real_ntwf=(NTWF_T)GetProcAddress(nt,"NtWriteFile");
          g_real_ntfsctl=(NTFSCTL_T)GetProcAddress(nt,"NtFsControlFile");
          if(g_real_ntrf)patch_export_entry(mod_expdir(nt),nt,"NtReadFile",(void*)hook_NtReadFile);
          if(g_real_ntwf)patch_export_entry(mod_expdir(nt),nt,"NtWriteFile",(void*)hook_NtWriteFile);
          if(g_real_ntfsctl)patch_export_entry(mod_expdir(nt),nt,"NtFsControlFile",(void*)hook_NtFsControlFile);
          g_real_ntwfso=(NTWFSO_T)GetProcAddress(nt,"NtWaitForSingleObject");
          g_real_ntwfmo=(NTWFMO_T)GetProcAddress(nt,"NtWaitForMultipleObjects");
          g_real_ntde=(NTDE_T)GetProcAddress(nt,"NtDelayExecution");
          if(g_real_ntwfso)patch_export_entry(mod_expdir(nt),nt,"NtWaitForSingleObject",(void*)hook_NtWaitForSingleObject);
          if(g_real_ntwfmo)patch_export_entry(mod_expdir(nt),nt,"NtWaitForMultipleObjects",(void*)hook_NtWaitForMultipleObjects);
          g_real_ntdiocf=(NTDIOCF_T)GetProcAddress(nt,"NtDeviceIoControlFile");
          if(g_real_ntdiocf)patch_export_entry(mod_expdir(nt),nt,"NtDeviceIoControlFile",(void*)hook_NtDeviceIoControlFile); } } }
    }
    {
        HMODULE adv = LoadLibraryW(L"advapi32.dll");
        if (adv) {
            g_real_cpauw = (CPAUW_T)GetProcAddress(adv,"CreateProcessAsUserW");
            if (g_real_cpauw) patch_export_entry(mod_expdir(adv),adv,"CreateProcessAsUserW",(void*)CreateProcessAsUserW);
            /* Win8 added token pseudo-handles such as GetCurrentProcessToken()
             * ((HANDLE)-4). Go's x/sys/windows uses those handles with the
             * system advapi32 implementation, but Win7 advapi32 rejects them
             * as invalid. Keep advapi32 as the system DLL while patching only
             * this process's export entry to the compatibility wrapper below. */
            g_real_gti = (GTI_T)GetProcAddress(adv,"GetTokenInformation");
            if (g_real_gti) patch_export_entry(mod_expdir(adv),adv,"GetTokenInformation",(void*)GetTokenInformation);
        }
    }
}

/* Downlevel ConPTY emulation backed by winpty: the agent hosts a real hidden
 * console for the child, so interactive console programs (cmd.exe, powershell)
 * get genuine console input records, and screen-scraped output is emitted as
 * UTF-8 VT regardless of the child's console codepage (GBK/CP936 included).
 * Falls back to direct pipe hookup if winpty is unavailable. */
#define PSEUDO_SLOTS 16

typedef struct winpty_s winpty_t;
typedef struct winpty_config_s winpty_config_t;
typedef struct winpty_error_s *winpty_error_ptr_t;
typedef struct winpty_spawn_config_s winpty_spawn_config_t;
typedef winpty_config_t* (WINAPI *WPCN)(UINT64,winpty_error_ptr_t*);
typedef void (WINAPI *WPCF)(winpty_config_t*);
typedef void (WINAPI *WPCSIS)(winpty_config_t*,int,int);
typedef void (WINAPI *WPCSAT)(winpty_config_t*,DWORD);
typedef winpty_t* (WINAPI *WPO)(const winpty_config_t*,winpty_error_ptr_t*);
typedef LPCWSTR (WINAPI *WPN)(winpty_t*);
typedef winpty_spawn_config_t* (WINAPI *WPSCN)(UINT64,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR,winpty_error_ptr_t*);
typedef void (WINAPI *WPSCF)(winpty_spawn_config_t*);
typedef BOOL (WINAPI *WPS)(winpty_t*,const winpty_spawn_config_t*,HANDLE*,HANDLE*,DWORD*,winpty_error_ptr_t*);
typedef BOOL (WINAPI *WPSS)(winpty_t*,int,int,winpty_error_ptr_t*);
typedef void (WINAPI *WPF)(winpty_t*);

static WPCN wp_config_new;
static WPCF wp_config_free;
static WPCSIS wp_config_set_initial_size;
static WPCSAT wp_config_set_agent_timeout;
static WPO wp_open;
static WPN wp_conin_name, wp_conout_name;
static WPSCN wp_spawn_config_new;
static WPSCF wp_spawn_config_free;
static WPS wp_spawn;
static WPSS wp_set_size;
static WPF wp_free;
static int wp_tried, wp_ok;

#define WINPTY_FLAG_ALLOW_CURPROC_DESKTOP_CREATION 0x8ull
#define WINPTY_SPAWN_FLAG_AUTO_SHUTDOWN 1ull

static void winpty_load(void) {
    HMODULE h;
    WCHAR path[MAX_PATH]; DWORD n,i,base=0,k;
    if (wp_tried) return;
    wp_tried=1;
    n=GetModuleFileNameW(g_k32inst,path,MAX_PATH-14);
    if(n){
        for(i=0;i<n;i++)if(path[i]==92)base=i+1;
        {static const WCHAR tail[]=L"winpty.dll";
         for(k=0;tail[k];k++)path[base+k]=tail[k];
         path[base+k]=0;}
        h=LoadLibraryW(path);
    } else h=NULL;
    if(!h)h=LoadLibraryW(L"winpty.dll");
    if(!h){k32log2("winpty-noload",0,0);return;}
    wp_config_new=(WPCN)GetProcAddress(h,"winpty_config_new");
    wp_config_free=(WPCF)GetProcAddress(h,"winpty_config_free");
    wp_config_set_initial_size=(WPCSIS)GetProcAddress(h,"winpty_config_set_initial_size");
    wp_config_set_agent_timeout=(WPCSAT)GetProcAddress(h,"winpty_config_set_agent_timeout");
    wp_open=(WPO)GetProcAddress(h,"winpty_open");
    wp_conin_name=(WPN)GetProcAddress(h,"winpty_conin_name");
    wp_conout_name=(WPN)GetProcAddress(h,"winpty_conout_name");
    wp_spawn_config_new=(WPSCN)GetProcAddress(h,"winpty_spawn_config_new");
    wp_spawn_config_free=(WPSCF)GetProcAddress(h,"winpty_spawn_config_free");
    wp_spawn=(WPS)GetProcAddress(h,"winpty_spawn");
    wp_set_size=(WPSS)GetProcAddress(h,"winpty_set_size");
    wp_free=(WPF)GetProcAddress(h,"winpty_free");
    if(wp_config_new&&wp_config_free&&wp_config_set_initial_size&&wp_config_set_agent_timeout&&wp_open&&wp_conin_name&&wp_conout_name&&wp_spawn_config_new&&wp_spawn_config_free&&wp_spawn&&wp_set_size&&wp_free){
        wp_ok=1;k32log2("winpty-ok",0,0);
    } else k32log2("winpty-missing",(DWORD)(ULONG_PTR)wp_open,(DWORD)(ULONG_PTR)wp_spawn);
}

typedef struct PSEUDO_SLOT_W7 {
    int used;
    HANDLE input;       /* duplicated rex input pipe read end */
    HANDLE output;      /* duplicated rex output pipe write end */
    winpty_t *wp;
    HANDLE wpin;        /* winpty conin pipe, write end */
    HANDLE wpout;       /* winpty conout pipe, read end */
    int spawned;
} PSEUDO_SLOT_W7;
static PSEUDO_SLOT_W7 g_pseudo[PSEUDO_SLOTS];
static HANDLE g_last_pseudo;

static void k32log2(const char *tag, DWORD a, DWORD b) {
    char path[MAX_PATH], buf[180];
    HANDLE h; DWORD n, pos=0, i;
    static const char hexdigits[]="0123456789abcdef";
    n=GetTempPathA(MAX_PATH-30,path); if(!n||n>=MAX_PATH-30)return;
    lstrcatA(path,"rexk32w7.log");
    h=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(h==INVALID_HANDLE_VALUE)return; SetFilePointer(h,0,NULL,FILE_END);
    buf[pos++]='[';{DWORD p=GetCurrentProcessId();for(i=0;i<8;i++)buf[pos++]=hexdigits[(p>>(28-i*4))&15];}
    buf[pos++]=']';
    {DWORD j=0;while(tag[j]&&pos<100){buf[pos]=tag[j];pos++;j++;}}
    buf[pos++]=' ';for(i=0;i<8;i++)buf[pos++]=hexdigits[(a>>(28-i*4))&15];
    buf[pos++]=' ';for(i=0;i<8;i++)buf[pos++]=hexdigits[(b>>(28-i*4))&15];
    buf[pos++]='\r';buf[pos++]='\n';WriteFile(h,buf,pos,&n,NULL);CloseHandle(h);
}

/* debug build: log a tag plus a wide string (narrowed to ASCII, ? for non-ascii) */
static void k32logw(const char *tag, DWORD a, LPCWSTR w) {
    char path[MAX_PATH], buf[300];
    HANDLE h; DWORD n, pos=0, i;
    static const char hexdigits[]="0123456789abcdef";
    n=GetTempPathA(MAX_PATH-30,path); if(!n||n>=MAX_PATH-30)return;
    lstrcatA(path,"rexk32w7.log");
    h=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(h==INVALID_HANDLE_VALUE)return; SetFilePointer(h,0,NULL,FILE_END);
    buf[pos++]='[';{DWORD p=GetCurrentProcessId();for(i=0;i<8;i++)buf[pos++]=hexdigits[(p>>(28-i*4))&15];}
    buf[pos++]=']';
    {DWORD j=0;while(tag[j]&&pos<100){buf[pos]=tag[j];pos++;j++;}}
    buf[pos++]=' ';for(i=0;i<8;i++)buf[pos++]=hexdigits[(a>>(28-i*4))&15];
    buf[pos++]=' ';
    if(w){for(i=0;w[i]&&pos<280;i++)buf[pos++]=(w[i]<128)?(char)w[i]:'?';}
    buf[pos++]='\r';buf[pos++]='\n';WriteFile(h,buf,pos,&n,NULL);CloseHandle(h);
}



/* rex's pipe ends come from Go's runtime, which opens overlapped-capable pipe
 * handles; a plain ReadFile there fails instantly with ERROR_IO_PENDING. Always
 * issue overlapped-form IO with a manual event: correct for overlapped handles
 * and harmless for pipes opened synchronously. */
static void pump_copy(HANDLE src, HANDLE dst, DWORD tag) {
    char buf[8192]; DWORD n,w,off,e;
    OVERLAPPED iov, oov;
    HANDLE iev=CreateEventW(NULL,TRUE,FALSE,NULL), oev=CreateEventW(NULL,TRUE,FALSE,NULL);
    k32log2("pump-start",tag,0);
    for(;;){
        int rr;
        {int _z;for(_z=0;_z<(int)sizeof(iov);_z++)((char*)&iov)[_z]=0;}iov.hEvent=iev;ResetEvent(iev);
        rr=ReadFile(src,buf,sizeof(buf),&n,&iov);
        if(!rr){
            e=GetLastError();
            if(e==ERROR_IO_PENDING){
                if(!GetOverlappedResult(src,&iov,&n,TRUE)){
                    e=GetLastError();
                    if(e==ERROR_OPERATION_ABORTED||e==ERROR_IO_INCOMPLETE){Sleep(30);continue;}
                    k32log2("pump-readerr",tag,e);break;
                }
            }else if(e==ERROR_OPERATION_ABORTED||e==ERROR_IO_INCOMPLETE){Sleep(30);continue;}
            else{k32log2("pump-readerr",tag,e);break;}
        }
        if(n==0){k32log2("pump-eof",tag,0);break;}
        k32log2("pump-data",tag,n);
        off=0;
        while(off<n){
            {int _z;for(_z=0;_z<(int)sizeof(oov);_z++)((char*)&oov)[_z]=0;}oov.hEvent=oev;ResetEvent(oev);
            if(!WriteFile(dst,buf+off,n-off,&w,&oov)){
                e=GetLastError();
                if(e==ERROR_IO_PENDING){
                    if(!GetOverlappedResult(dst,&oov,&w,TRUE)){
                        e=GetLastError();
                        if(e==ERROR_OPERATION_ABORTED||e==ERROR_IO_INCOMPLETE)continue;
                        k32log2("pump-writerr",tag,e);return;
                    }
                }else if(e==ERROR_OPERATION_ABORTED||e==ERROR_IO_INCOMPLETE)continue;
                else{k32log2("pump-writerr",tag,e);return;}
            }
            if(w==0){k32log2("pump-wrzero",tag,0);return;}
            off+=w;
        }
    }
    CloseHandle(iev);CloseHandle(oev);
}

static DWORD WINAPI pump_in_thread(LPVOID pv) {
    PSEUDO_SLOT_W7 *s=(PSEUDO_SLOT_W7*)pv;
    pump_copy(s->input,s->wpin,1);
    CloseHandle(s->wpin); s->wpin=NULL;
    return 0;
}
static DWORD WINAPI pump_out_thread(LPVOID pv) {
    PSEUDO_SLOT_W7 *s=(PSEUDO_SLOT_W7*)pv;
    pump_copy(s->wpout,s->output,2);
    CloseHandle(s->output); s->output=NULL;
    return 0;
}

HRESULT WINAPI CreatePseudoConsole(COORD size, HANDLE hInput, HANDLE hOutput, DWORD dwFlags, HANDLE *phPC) {
    int i,cols,rows;
    (void)dwFlags;
    if (!phPC || !hInput || !hOutput || hInput==INVALID_HANDLE_VALUE || hOutput==INVALID_HANDLE_VALUE) return E_INVALIDARG;
    winpty_load();
    for (i=0;i<PSEUDO_SLOTS;i++) {
        if (!g_pseudo[i].used) {
            PSEUDO_SLOT_W7 *s=&g_pseudo[i];
            HANDLE in=NULL,out=NULL;
            if (!DuplicateHandle(GetCurrentProcess(),hInput,GetCurrentProcess(),&in,0,TRUE,DUPLICATE_SAME_ACCESS)) return HRESULT_FROM_WIN32(GetLastError());
            if (!DuplicateHandle(GetCurrentProcess(),hOutput,GetCurrentProcess(),&out,0,TRUE,DUPLICATE_SAME_ACCESS)) { CloseHandle(in); return HRESULT_FROM_WIN32(GetLastError()); }
            s->used=1; s->input=in; s->output=out; s->wp=NULL; s->wpin=NULL; s->wpout=NULL; s->spawned=0;
            if (wp_ok) {
                winpty_config_t *cfg;
                winpty_error_ptr_t err=NULL;
                cols=(int)size.X; rows=(int)size.Y;
                if(cols<1)cols=80; if(rows<1)rows=24;
                cfg=wp_config_new(WINPTY_FLAG_ALLOW_CURPROC_DESKTOP_CREATION,&err);
                if(cfg){
                    wp_config_set_initial_size(cfg,cols,rows);
                    if(wp_config_set_agent_timeout)wp_config_set_agent_timeout(cfg,20000);
                    s->wp=wp_open(cfg,&err);
                    wp_config_free(cfg);
                }
                if(s->wp){
                    LPCWSTR nin=wp_conin_name(s->wp), nout=wp_conout_name(s->wp);
                    if(nin&&nout){
                        s->wpin=CreateFileW(nin,GENERIC_WRITE,0,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
                        s->wpout=CreateFileW(nout,GENERIC_READ,0,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
                    }
                    if(s->wpin&&s->wpin!=INVALID_HANDLE_VALUE&&s->wpout&&s->wpout!=INVALID_HANDLE_VALUE){
                        HANDLE t1,t2;
                        t1=CreateThread(NULL,0,pump_in_thread,s,0,NULL);
                        t2=CreateThread(NULL,0,pump_out_thread,s,0,NULL);
                        if(t1)CloseHandle(t1);
                        if(t2)CloseHandle(t2);
                        k32log2("createpc-wp",(DWORD)size.X,(DWORD)(i+1));
                    } else {
                        if(s->wpin&&s->wpin!=INVALID_HANDLE_VALUE)CloseHandle(s->wpin);
                        if(s->wpout&&s->wpout!=INVALID_HANDLE_VALUE)CloseHandle(s->wpout);
                        s->wpin=NULL;s->wpout=NULL;
                        wp_free(s->wp);s->wp=NULL;
                        k32log2("createpc-wpnofifo",0,0);
                    }
                } else k32log2("createpc-wpopenfail",0,0);
            }
            *phPC=(HANDLE)(ULONG_PTR)(i+1);
            g_last_pseudo=*phPC;
            k32log2("createpc",(DWORD)size.X,(DWORD)(i+1));
            return S_OK;
        }
    }
    return E_OUTOFMEMORY;
}

HRESULT WINAPI ResizePseudoConsole(HANDLE hPC, COORD size) {
    ULONG_PTR n=(ULONG_PTR)hPC;
    int cols=(int)size.X, rows=(int)size.Y;
    if(cols<1||rows<1)return E_INVALIDARG;
    if (n>=1 && n<=PSEUDO_SLOTS && g_pseudo[n-1].used && g_pseudo[n-1].wp)
        wp_set_size(g_pseudo[n-1].wp,cols,rows,NULL);
    return S_OK;
}

VOID WINAPI ClosePseudoConsole(HANDLE hPC) {
    ULONG_PTR n=(ULONG_PTR)hPC;
    if (n>=1 && n<=PSEUDO_SLOTS && g_pseudo[n-1].used) {
        PSEUDO_SLOT_W7 *s=&g_pseudo[n-1];
        if(s->wp){
            if(s->wpin)CloseHandle(s->wpin);
            if(s->wpout)CloseHandle(s->wpout);
            wp_free(s->wp);
            s->wp=NULL;s->wpin=NULL;s->wpout=NULL;
        }
        if(s->input){CloseHandle(s->input);s->input=NULL;}
        if(s->output){CloseHandle(s->output);s->output=NULL;}
        s->used=0;
    }
    if (g_last_pseudo==hPC) g_last_pseudo=NULL;
}

typedef BOOL (WINAPI *UPTA)(LPPROC_THREAD_ATTRIBUTE_LIST,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
BOOL WINAPI UpdateProcThreadAttribute(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList, DWORD dwFlags, DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize, PVOID lpPreviousValue, PSIZE_T lpReturnSize) {
    UPTA realfn=g_real_upta;
    if (!realfn) { HMODULE k32=GetModuleHandleW(L"kernel32.dll"); realfn=k32?(UPTA)GetProcAddress(k32,"UpdateProcThreadAttribute"):NULL; }
    k32log2("upta-any",(DWORD)Attribute,cbSize);
    if (Attribute==(DWORD_PTR)0x00020016) {
        if (lpValue && cbSize>=sizeof(HANDLE)) {
            if ((ULONG_PTR)lpValue<=0xffff) g_last_pseudo=(HANDLE)lpValue;
            else g_last_pseudo=*(HANDLE*)lpValue;
        }
        k32log2("upta-pseudo",(DWORD)(ULONG_PTR)g_last_pseudo,cbSize);
        return TRUE;
    }
    if (!realfn) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return realfn(lpAttributeList,dwFlags,Attribute,lpValue,cbSize,lpPreviousValue,lpReturnSize);
}

typedef struct STARTUPINFOEXW7 {
    STARTUPINFOW StartupInfo;
    PVOID lpAttributeList;
} STARTUPINFOEXW7;

static void copy_bytes7(void *dst, const void *src, SIZE_T n) {
    SIZE_T i; unsigned char *d=(unsigned char*)dst; const unsigned char *s=(const unsigned char*)src;
    for(i=0;i<n;i++)d[i]=s[i];
}

typedef BOOL (WINAPI *CPW)(LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);

static WCHAR lower_w7(WCHAR c) {
    if(c>=L'A'&&c<=L'Z')return c+32;
    return c;
}
static int contains_w7(const WCHAR *hay,const WCHAR *needle) {
    DWORD i,j;
    if(!hay)return 0;
    for(i=0;hay[i];i++){
        for(j=0;needle[j];j++){
            if(!hay[i+j]||lower_w7(hay[i+j])!=lower_w7(needle[j]))break;
        }
        if(!needle[j])return 1;
    }
    return 0;
}
static DWORD len_w7(const WCHAR *s){DWORD n=0;while(s&&s[n])n++;return n;}
static void copy_w7(WCHAR *d,const WCHAR *s,DWORD n){DWORD i;for(i=0;i<n;i++)d[i]=s[i];}
static DWORD find_w7(const WCHAR *hay,const WCHAR *needle) {
    DWORD i,j;
    if(!hay)return 0xffffffff;
    for(i=0;hay[i];i++){
        for(j=0;needle[j];j++){
            if(!hay[i+j]||lower_w7(hay[i+j])!=lower_w7(needle[j]))break;
        }
        if(!needle[j])return i;
    }
    return 0xffffffff;
}
static void server_shim_path_w7(WCHAR *out,DWORD cap) {
    WCHAR mod[MAX_PATH];DWORD n,i,base=0;
    static const WCHAR tail[]={92,L's',L'e',L'r',L'v',L'e',L'r',92,L'r',L'e',L'x',L'-',L's',L'e',L'r',L'v',L'e',L'r',L'.',L'e',L'x',L'e',0};
    static const WCHAR flat[]={92,L'r',L'e',L'x',L'-',L's',L'e',L'r',L'v',L'e',L'r',L'.',L'e',L'x',L'e',0};
    out[0]=0;
    n=GetModuleFileNameW(g_k32inst,mod,MAX_PATH-1);if(!n)return;
    for(i=0;i<n;i++)if(mod[i]==92)base=i+1;
    if(base+sizeof(tail)/sizeof(tail[0])<cap){
        copy_w7(out,mod,base);copy_w7(out+base,tail,sizeof(tail)/sizeof(tail[0]));
        if(GetFileAttributesW(out)!=INVALID_FILE_ATTRIBUTES)return;
    }
    /* The extraction layout (%LOCALAPPDATA%\Superlogical\Rexin) has no
     * server\ subdirectory: the patched server sits next to the shim. */
    if(base+sizeof(flat)/sizeof(flat[0])<cap){
        copy_w7(out,mod,base);copy_w7(out+base,flat,sizeof(flat)/sizeof(flat[0]));
        if(GetFileAttributesW(out)!=INVALID_FILE_ATTRIBUTES)return;
    }
    out[0]=0;
}
static DWORD rewrite_server_cmd_w7(LPWSTR cmd,WCHAR *out,DWORD cap) {
    static const WCHAR exe[]={L'r',L'e',L'x',L'-',L's',L'e',L'r',L'v',L'e',L'r',L'.',L'e',L'x',L'e',0};
    WCHAR target[MAX_PATH];DWORD pos,end,suf,n=0,i;
    pos=find_w7(cmd,exe);if(pos==0xffffffff)return 0;
    end=pos+(sizeof(exe)/sizeof(exe[0]))-1;
    if(cmd[end]==L'\"')end++;
    suf=end;
    server_shim_path_w7(target,MAX_PATH);if(!target[0])return 0;
    out[n++]=L'\"';for(i=0;target[i]&&n+2<cap;i++)out[n++]=target[i];out[n++]=L'\"';
    while(cmd[suf]&&n+1<cap)out[n++]=cmd[suf++];
    out[n]=0;
    return 1;
}
static void append_w7(WCHAR *dst, const WCHAR *srcv) {
    while (*srcv) *dst++ = *srcv++;
    *dst = 0;
}
static int cmp_asc_w7(const WCHAR *w, const char *a) {
    DWORD i;
    for (i = 0; a[i]; i++) {
        if (!w[i] || w[i] != (WCHAR)a[i]) return 0;
    }
    return 1;
}
/* Build a copy of a Unicode env block with SSH_ASKPASS redirected from
 * rex-server.exe to rex-askpass.exe (our Win32 password dialog helper).
 * Returns NULL when no rewrite is needed. Caller frees with LocalFree. */
static LPWSTR rewrite_askpass_env_w7(LPCWSTR env) {
    LPCWSTR p;
    DWORD total = 0;
    int found = 0;
    WCHAR selfdir[MAX_PATH];
    WCHAR askpath[MAX_PATH + 32];
    DWORD i;

    if (!env) return NULL;
    /* locate our own directory for the bridge exe path */
    {
        HMODULE self = NULL;
        DWORD n;
        /* k32w7.dll handle: use a static variable stored at init if available;
         * fall back to module of this function via GetModuleHandleEx */
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)&rewrite_askpass_env_w7, &self) || !self) { k32log2("askpass-nomod",0,0); return NULL; }
        n = GetModuleFileNameW(self, selfdir, MAX_PATH - 1);
        if (!n || n >= MAX_PATH) return NULL;
        while (n > 0 && selfdir[n] != L'\\') n--;
        selfdir[n] = 0;
    }
    append_w7(askpath, selfdir);
    append_w7(askpath + len_w7(askpath), L"\\rex-askpass.exe");
    if (GetFileAttributesW(askpath) == INVALID_FILE_ATTRIBUTES) { k32log2("askpass-noexe",0,0); return NULL; }

    /* scan: detect SSH_ASKPASS entry whose value mentions rex-server.exe */
    p = env;
    while (*p) {
        DWORD L = len_w7(p);
        total += L + 1;
        if ((L > 11) && cmp_asc_w7(p, "SSH_ASKPASS=")) {
            k32log2("askpass-envseen", L, contains_w7(p, L"rex-server.exe") ? 1 : 0);
        }
        if ((L > 11) && cmp_asc_w7(p, "SSH_ASKPASS=") && contains_w7(p, L"rex-server.exe")) found = 1;
        p += L + 1;
    }
    total++; /* final double-null */
    if (!found) return NULL;

    {
        DWORD asklen = len_w7(askpath);
        LPWSTR out = (LPWSTR)LocalAlloc(LMEM_FIXED, (total + asklen + 16) * sizeof(WCHAR));
        LPWSTR w = out;
        if (!out) return NULL;
        p = env;
        while (*p) {
            DWORD L = len_w7(p);
            DWORD i2;
            if ((L > 11) && cmp_asc_w7(p, "SSH_ASKPASS=") && contains_w7(p, L"rex-server.exe")) {
                const WCHAR *q = p;
                for (i2 = 0; i2 < 12; i2++) *w++ = *q++;
                for (i2 = 0; i2 < asklen; i2++) *w++ = askpath[i2];
                *w++ = 0;
                k32log2("askpass-rewrite", asklen, 0);
            } else {
                for (i2 = 0; i2 < L; i2++) *w++ = p[i2];
                *w++ = 0;
            }
            p += L + 1;
        }
        *w++ = 0;
        return out;
    }
}

static int hidden_console_target_w7(LPCWSTR app, LPCWSTR cmd) {
    static const WCHAR *names[] = {
        L"winpty-agent.exe", L"rex-server.exe", L"openconsole.exe",
        L"ssh.exe", L"cmd.exe", L"powershell.exe"
    };
    DWORD i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if ((app && contains_w7(app, names[i])) || (cmd && contains_w7(cmd, names[i]))) return 1;
    }
    return 0;
}

BOOL WINAPI CreateProcessAsUserW(HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation) {
    CPAUW_T realfn = g_real_cpauw;
    DWORD stdout_handle = 0;
    if (lpStartupInfo) stdout_handle = (DWORD)(ULONG_PTR)lpStartupInfo->hStdOutput;
    k32log2("cpauw-any",dwCreationFlags,stdout_handle);
    /* Win7 advapi32 CreateProcessAsUserW does preserve
     * PROC_THREAD_ATTRIBUTE_HANDLE_LIST. Calling CreateProcessInternalW
     * directly instead returns ERROR_FILE_NOT_FOUND for the same extended
     * startup info, so always use the real API. */
    if (!realfn) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return realfn(hToken,lpApplicationName,lpCommandLine,lpProcessAttributes,
                  lpThreadAttributes,bInheritHandles,dwCreationFlags,lpEnvironment,
                  lpCurrentDirectory,lpStartupInfo,lpProcessInformation);
}

BOOL WINAPI CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation) {
    CPW realfn=g_real_cpw;
    HMODULE k32;
    STARTUPINFOEXW7 ex;
    STARTUPINFOEXW7 hex;
    STARTUPINFOW hsi;
    LPWSTR envrewrite = NULL;
    if(!realfn){k32=GetModuleHandleW(L"kernel32.dll");realfn=k32?(CPW)GetProcAddress(k32,"CreateProcessW"):NULL;}
    if ((lpCommandLine && contains_w7(lpCommandLine, L"ssh.exe")) || (lpApplicationName && contains_w7(lpApplicationName, L"ssh.exe"))) {
        DWORD hasap = 0;
        if (lpEnvironment) {
            LPCWSTR ep = (LPCWSTR)lpEnvironment;
            while (*ep) {
                DWORD eL = len_w7(ep);
                if ((eL > 11) && cmp_asc_w7(ep, "SSH_ASKPASS=")) { hasap = 1 + (contains_w7(ep, L"rex-server.exe") ? 1 : 0); break; }
                ep += eL + 1;
            }
        }
        k32log2("cpw-sshspawn", lpEnvironment ? (hasap ? hasap + 10 : 1) : 0, (DWORD)(ULONG_PTR)lpEnvironment);
        if (lpEnvironment) {
            LPCWSTR ep = (LPCWSTR)lpEnvironment;
            while (*ep) {
                DWORD eL = len_w7(ep);
                if (eL > 22 && cmp_asc_w7(ep, "REX_SSH_ASKPASS_SOCKET=")) { k32logw("cpw-apsock", 0, ep + 22); break; }
                ep += eL + 1;
            }
        }
    }
    if ((lpCommandLine && contains_w7(lpCommandLine, L"ssh-tunnel")) && lpEnvironment) {
        LPCWSTR ep=(LPCWSTR)lpEnvironment; int guard=0;
        while(*ep&&guard<200){
            DWORD eL=len_w7(ep);
            if(eL>1)k32logw("cpw-tunenv",eL,ep);
            ep+=eL+1; guard++;
        }
    }
    envrewrite = rewrite_askpass_env_w7((LPCWSTR)lpEnvironment);
    if (envrewrite) lpEnvironment = envrewrite;
    HANDLE hp=g_last_pseudo;
    DWORD flags=dwCreationFlags;
    BOOL inherit=bInheritHandles;
    LPSTARTUPINFOW use=lpStartupInfo;
    ULONG_PTR slot;
    if (!realfn) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    if (lpApplicationName) k32logw("cpw-app",dwCreationFlags,lpApplicationName);
    if (lpCommandLine) k32logw("cpw-cmd",dwCreationFlags,lpCommandLine);
    slot=(ULONG_PTR)hp;
    /* Only pseudo-console spawns carry EXTENDED_STARTUPINFO_PRESENT with the
     * attribute list. Plain CreateProcessW calls (including winpty.dll's
     * internal winpty-agent spawn, which happens right after
     * CreatePseudoConsole while g_last_pseudo is set) must pass through. */
    if (!(flags & 0x00080000)) hp=NULL;
    slot=(ULONG_PTR)hp;
    if (lpStartupInfo && slot>=1 && slot<=PSEUDO_SLOTS && g_pseudo[slot-1].used) {
        PSEUDO_SLOT_W7 *s=&g_pseudo[slot-1];
        if (s->wp && !s->spawned) {
            /* Real console-backed spawn through winpty-agent: the child gets a
             * genuine console with interactive input records. */
            winpty_spawn_config_t *scfg;
            winpty_error_ptr_t werr=NULL;
            WCHAR appcmd[2048];
            LPCWSTR appname=NULL, cmdline=lpCommandLine;
            if (lpApplicationName) {
                if (!cmdline) {
                    DWORD n=0,i;
                    appcmd[n++]=L'\"';
                    for(i=0;lpApplicationName[i]&&n+2<2048;i++)appcmd[n++]=lpApplicationName[i];
                    appcmd[n++]=L'\"';appcmd[n]=0;
                    cmdline=appcmd;
                }
            }
            scfg=wp_spawn_config_new(WINPTY_SPAWN_FLAG_AUTO_SHUTDOWN,appname,cmdline,lpCurrentDirectory,(LPCWSTR)lpEnvironment,&werr);
            if (scfg) {
                HANDLE ph=NULL,th=NULL; DWORD cerr=0;
                BOOL sok=wp_spawn(s->wp,scfg,&ph,&th,&cerr,&werr);
                wp_spawn_config_free(scfg);
                if (sok) {
                    if (lpProcessInformation) {
                        lpProcessInformation->hProcess=ph;
                        lpProcessInformation->hThread=th;
                        lpProcessInformation->dwProcessId=ph?GetProcessId(ph):0;
                        lpProcessInformation->dwThreadId=th?GetThreadId(th):0;
                    } else {
                        if(ph)CloseHandle(ph);
                        if(th)CloseHandle(th);
                    }
                    s->spawned=1;
                    g_last_pseudo=NULL;
                    k32log2("createproc-wpspawn",(DWORD)slot,(DWORD)(ULONG_PTR)ph);
                    return TRUE;
                }
                k32log2("createproc-wpspawnfail",cerr,(DWORD)slot);
            } else k32log2("createproc-wpcfgfail",(DWORD)slot,0);
        }
        copy_bytes7(&ex,lpStartupInfo,sizeof(ex));
        ex.lpAttributeList=NULL;
        ex.StartupInfo.dwFlags|=STARTF_USESTDHANDLES;
        ex.StartupInfo.hStdInput=g_pseudo[slot-1].input;
        ex.StartupInfo.hStdOutput=g_pseudo[slot-1].output;
        ex.StartupInfo.hStdError=g_pseudo[slot-1].output;
        use=&ex.StartupInfo;
        inherit=TRUE;
        flags &= ~(DWORD)0x00080000; /* EXTENDED_STARTUPINFO_PRESENT */
        k32log2("createproc-pseudo",(DWORD)slot,(DWORD)(ULONG_PTR)ex.StartupInfo.hStdInput);
        g_last_pseudo=NULL;
    }
    if (hidden_console_target_w7(lpApplicationName,lpCommandLine)) {
        DWORD zi;
        if ((flags & 0x00080000) && use) {
            /* Preserve PROC_THREAD_ATTRIBUTE_HANDLE_LIST. Rex passes its
             * readiness pipe to rex-server this way; discarding the attribute
             * list makes the child start but never report readiness. */
            copy_bytes7(&hex,use,sizeof(hex));
            hex.StartupInfo.cb = sizeof(hex);
            hex.StartupInfo.dwFlags |= STARTF_USESHOWWINDOW;
            hex.StartupInfo.wShowWindow = SW_HIDE;
            use = &hex.StartupInfo;
        } else {
            if (use) {
                copy_bytes7(&hsi,use,sizeof(hsi));
            } else {
                for (zi = 0; zi < sizeof(hsi); zi++) ((unsigned char *)&hsi)[zi] = 0;
            }
            hsi.cb = sizeof(hsi);
            hsi.dwFlags |= STARTF_USESHOWWINDOW;
            hsi.wShowWindow = SW_HIDE;
            use = &hsi;
        }
        k32log2("createproc-hideconsole",flags,(DWORD)(ULONG_PTR)(use?((STARTUPINFOW*)use)->hStdOutput:0));
    }
    {
        WCHAR rewritten[2048];
        WCHAR appcopy[MAX_PATH];
        LPCWSTR app=lpApplicationName;
        LPWSTR cmd=lpCommandLine;
        int isserver=(lpApplicationName&&contains_w7(lpApplicationName,L"rex-server.exe"))||(lpCommandLine&&contains_w7(lpCommandLine,L"rex-server.exe"));
        if(isserver){
            server_shim_path_w7(appcopy,MAX_PATH);
            if(appcopy[0]){
                app=appcopy;
                if(lpCommandLine&&rewrite_server_cmd_w7(lpCommandLine,rewritten,2048))cmd=rewritten;
                k32log2("createproc-redirect",1,0);
            }
        }
        {
            BOOL rc = realfn(app,cmd,lpProcessAttributes,lpThreadAttributes,inherit,flags,lpEnvironment,lpCurrentDirectory,use,lpProcessInformation);
            if (envrewrite) LocalFree(envrewrite);
            return rc;
        }
    }
}

typedef BOOL (WINAPI *OPT)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *OTT)(HANDLE, DWORD, BOOL, PHANDLE);

static HMODULE advapi32_module(void) {
    return LoadLibraryW(L"advapi32.dll");
}

static BOOL duplicate_current_thread(PHANDLE out) {
    return DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), out,
                           THREAD_QUERY_INFORMATION, FALSE, 0);
}

static BOOL open_real_thread_token(HMODULE adv, DWORD access, BOOL open_as_self, PHANDLE out) {
    OTT openfn = (OTT)GetProcAddress(adv, "OpenThreadToken");
    HANDLE thread = NULL;
    BOOL ok;
    if (!openfn || !duplicate_current_thread(&thread)) return FALSE;
    ok = openfn(thread, access, open_as_self, out);
    CloseHandle(thread);
    return ok;
}

BOOL WINAPI OpenThreadToken(HANDLE ThreadHandle, DWORD DesiredAccess, BOOL OpenAsSelf, PHANDLE TokenHandle) {
    HMODULE adv = advapi32_module();
    OTT realfn = adv ? (OTT)GetProcAddress(adv, "OpenThreadToken") : NULL;
    HANDLE realthread = ThreadHandle;
    HANDLE duplicated = NULL;
    BOOL ok;
    if (!realfn) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (ThreadHandle == (HANDLE)(LONG_PTR)-2) {
        if (!duplicate_current_thread(&duplicated)) return FALSE;
        realthread = duplicated;
    }
    ok = realfn(realthread, DesiredAccess, OpenAsSelf, TokenHandle);
    if (duplicated) {
        DWORD err = GetLastError();
        CloseHandle(duplicated);
        SetLastError(err);
    }
    return ok;
}

BOOL WINAPI GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength) {
    typedef BOOL (WINAPI *GTI)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
    HMODULE adv = advapi32_module();
    GTI realfn = g_real_gti;
    OPT openproc = adv ? (OPT)GetProcAddress(adv, "OpenProcessToken") : NULL;
    HANDLE realtoken = TokenHandle;
    HANDLE opened = NULL;
    BOOL ok;
    if (!realfn || !openproc) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    if (TokenHandle == (HANDLE)(LONG_PTR)-4) {
        if (!openproc(GetCurrentProcess(), TOKEN_QUERY, &opened)) return FALSE;
    } else if (TokenHandle == (HANDLE)(LONG_PTR)-5 || TokenHandle == (HANDLE)(LONG_PTR)-6) {
        BOOL as_self = TokenHandle == (HANDLE)(LONG_PTR)-6;
        if (!open_real_thread_token(adv, TOKEN_QUERY, as_self, &opened)) {
            if (as_self) {
                if (!openproc(GetCurrentProcess(), TOKEN_QUERY, &opened)) return FALSE;
            } else {
                return FALSE;
            }
        }
    }
    if (opened) realtoken = opened;
    ok = realfn(realtoken, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
    if (opened) {
        DWORD err = GetLastError();
        CloseHandle(opened);
        SetLastError(err);
    }
    return ok;
}
