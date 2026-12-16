/* rex onefile r24: self-extracting single-exe launcher for Win7-compatible Rex.
 * Overlay format appended after exe image:
 *   repeated: [u32 namelen][name bytes][u64 filesize][file bytes]
 *   footer:   [u32 payloadlen][8-byte magic "RW7ONE1x"]  (at very end of file)
 * Extracts payload into %LOCALAPPDATA%\Superlogical\Rex (names may carry
 * subdirs such as bin\...), removes stale files from older releases, then
 * launches rex.exe (the real patched binary, same architecture as stock rex)
 * passing through command line args.
 */
#include <windows.h>

typedef unsigned long long u64;

static void append_w(LPWSTR dst, LPCWSTR src) {
    while (*src) *dst++ = *src++;
    *dst = 0;
}
static DWORD len_w(LPCWSTR s) { DWORD n = 0; while (s[n]) n++; return n; }

static void logline(const char *tag, DWORD val) {
    static const char hd[] = "0123456789abcdef";
    char buf[96]; DWORD n; int i; DWORD pos = 0;
    WCHAR tp[600]; DWORD tl = GetEnvironmentVariableW(L"TEMP", tp, 500);
    if (!tl) return;
    {
        const WCHAR *suffix = L"\\rexonefile.log";
        DWORD k = 0;
        while (suffix[k]) { tp[tl + k] = suffix[k]; k++; }
        tp[tl + k] = 0;
    }
    HANDLE h = CreateFileW(tp, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    while (tag[pos] && pos < 60) { buf[pos] = tag[pos]; pos++; }
    buf[pos++] = '=';
    for (i = 0; i < 8; i++) buf[pos++] = hd[(val >> (28 - i * 4)) & 15];
    buf[pos++] = 13; buf[pos++] = 10;
    WriteFile(h, buf, pos, &n, NULL);
    CloseHandle(h);
}

static HANDLE open_self(void) {
    WCHAR mod[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, mod, MAX_PATH);
    if (!n || n >= MAX_PATH) return INVALID_HANDLE_VALUE;
    return CreateFileW(mod, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, 0, NULL);
}

static unsigned char *read_payload(HANDLE f, DWORD *outlen) {
    unsigned char foot[12];
    DWORD rd = 0, plen;
    LARGE_INTEGER pos, sz;
    unsigned char *buf;
    sz.QuadPart = 0;
    GetFileSizeEx(f, &sz);
    if (sz.QuadPart < 12) return 0;
    pos.QuadPart = sz.QuadPart - 12;
    SetFilePointerEx(f, pos, NULL, FILE_BEGIN);
    if (!ReadFile(f, foot, 12, &rd, NULL) || rd != 12) return 0;
    if (foot[4] != 'R' || foot[5] != 'W' || foot[6] != '7' || foot[7] != 'O') return 0;
    plen = (DWORD)foot[0] | ((DWORD)foot[1] << 8) | ((DWORD)foot[2] << 16) | ((DWORD)foot[3] << 24);
    if (!plen || plen > 400000000 || plen + 12 > (DWORD)sz.QuadPart) return 0;
    buf = (unsigned char *)LocalAlloc(LMEM_FIXED, plen);
    if (!buf) return 0;
    pos.QuadPart = sz.QuadPart - 12 - plen;
    SetFilePointerEx(f, pos, NULL, FILE_BEGIN);
    {
        DWORD got = 0, total = 0;
        while (total < plen) {
            DWORD want = plen - total;
            if (want > (1 << 24)) want = (1 << 24);
            if (!ReadFile(f, buf + total, want, &got, NULL) || !got) { LocalFree(buf); return 0; }
            total += got;
        }
    }
    *outlen = plen;
    return buf;
}

static void mkdirs(LPCWSTR base) {
    WCHAR tmp[520];
    tmp[0] = 0;
    append_w(tmp, base);
    append_w(tmp + len_w(tmp), L"\\Superlogical");
    CreateDirectoryW(tmp, NULL);
    append_w(tmp + len_w(tmp), L"\\Rex");
    CreateDirectoryW(tmp, NULL);
    append_w(tmp + len_w(tmp), L"\\bin");
    CreateDirectoryW(tmp, NULL);
}

static DWORD crc32w7(const unsigned char *data, u64 len, DWORD crc, HANDLE hf) {
    static DWORD tbl[256];
    static int tblinit = 0;
    DWORD i; u64 j;
    if (!tblinit) {
        DWORD c; int k;
        for (i = 0; i < 256; i++) {
            c = i;
            for (k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >> 1)) : (c >> 1);
            tbl[i] = c;
        }
        tblinit = 1;
    }
    crc = crc ^ 0xFFFFFFFF;
    if (hf != INVALID_HANDLE_VALUE) {
        static unsigned char chunk[65536]; DWORD got = 0;
        LARGE_INTEGER zero; zero.QuadPart = 0;
        SetFilePointerEx(hf, zero, NULL, FILE_BEGIN);
        while (len) {
            DWORD want = len > 65536 ? 65536 : (DWORD)len;
            if (!ReadFile(hf, chunk, want, &got, NULL) || got != want) return crc ^ 0xFFFFFFFF;
            for (i = 0; i < want; i++) crc = tbl[(crc ^ chunk[i]) & 0xFF] ^ (crc >> 8);
            len -= want;
        }
        return crc ^ 0xFFFFFFFF;
    }
    for (j = 0; j < len; j++) crc = tbl[(crc ^ data[j]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFF;
}

/* write file, renaming aside if locked */
static void write_file(LPCWSTR path, unsigned char *data, u64 fsz) {
    HANDLE h;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER exsz; exsz.QuadPart = 0;
        GetFileSizeEx(h, &exsz);
        if ((u64)exsz.QuadPart == fsz) {
            logline("st-crc-cmp", (DWORD)fsz);
            DWORD crcwant = crc32w7(data, fsz, 0, INVALID_HANDLE_VALUE);
            DWORD crchave = crc32w7(NULL, fsz, 0, h);
            if (crcwant == crchave) { CloseHandle(h); return; }
        }
        CloseHandle(h);
    }
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        /* locked: rename the old file aside, then write fresh */
        WCHAR aside[620];
        DWORD k = 0, alen = len_w(path);
        for (k = 0; k < alen && k < 590; k++) aside[k] = path[k];
        append_w(aside + alen, L".old");
        DeleteFileW(aside);
        if (MoveFileW(path, aside)) {
            h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        }
        if (h == INVALID_HANDLE_VALUE) {
            logline("wr-fail", GetLastError());
            return;
        }
    }
    {
        u64 left = fsz;
        while (left) {
            DWORD want = left > (1 << 24) ? (1 << 24) : (DWORD)left, wr = 0;
            if (!WriteFile(h, data, want, &wr, NULL) || wr != want) break;
            data += want;
            left -= want;
        }
    }
    CloseHandle(h);
}

static int extract_payload(unsigned char *buf, DWORD plen, WCHAR *rootslash) {
    DWORD off = 0;
    while (off + 4 < plen) {
        DWORD nl = (DWORD)buf[off] | ((DWORD)buf[off+1] << 8) | ((DWORD)buf[off+2] << 16) | ((DWORD)buf[off+3] << 24);
        u64 fsz; DWORD i; WCHAR path[600];
        if (!nl || nl > 200 || off + 4 + nl + 8 > plen) return 1;
        fsz = 0;
        for (i = 0; i < 8; i++) fsz |= ((u64)buf[off+4+nl+i]) << (8*i);
        if (off + 4 + nl + 8 + fsz > plen) return 2;
        path[0] = 0;
        append_w(path, rootslash);
        {
            DWORD basec = len_w(path);
            for (i = 0; i < nl && basec + i < 590; i++) path[basec+i] = (WCHAR)buf[off+4+i];
            path[basec+i] = 0;
        }
        {
            WCHAR dirbuf[600];
            DWORD dl = len_w(path);
            DWORD k;
            for (k = 0; k < dl && k < 590; k++) dirbuf[k] = path[k];
            dirbuf[dl] = 0;
            for (k = 0; k < dl; k++) {
                if (dirbuf[k] == L'\\' && k > len_w(rootslash)) {
                    dirbuf[k] = 0;
                    CreateDirectoryW(dirbuf, NULL);
                    dirbuf[k] = L'\\';
                }
            }
        }
        write_file(path, buf + off + 4 + nl + 8, fsz);
        off += 4 + nl + 8 + (DWORD)fsz;
    }
    return 0;
}

static void delete_stale(LPCWSTR rootslash) {
    static const char *names[] = {
        "bin\\rex-real.exe", "bin\\rex-askpass.exe", "bin\\ssh-real.exe",
        "rex-real.exe", "rex-askpass.exe", "ssh-real.exe", "ssh.exe",
        "rex-core.exe", "rex-proxy-backup.exe",
        "bin\\d3d11.dll", "bin\\d3d11kb.dll", "bin\\dxgi.dll", "bin\\dxgikb.dll", "bin\\D3D10Warp.dll",
        0
    };
    int i;
    for (i = 0; names[i]; i++) {
        WCHAR path[600];
        DWORD k, basec;
        path[0] = 0;
        append_w(path, rootslash);
        basec = len_w(path);
        for (k = 0; names[i][k] && basec + k < 590; k++) path[basec+k] = (WCHAR)names[i][k];
        path[basec+k] = 0;
        DeleteFileW(path);
    }
    /* password cache files from the custom-askpass era */
    {
        WCHAR pat[600];
        WIN32_FIND_DATAW fd;
        HANDLE hf;
        pat[0] = 0;
        append_w(pat, rootslash);
        append_w(pat + len_w(pat), L"bin\\pwcache-*.bin");
        hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                WCHAR fp[600];
                fp[0] = 0;
                append_w(fp, rootslash);
                append_w(fp + len_w(fp), L"bin\\");
                append_w(fp + len_w(fp), fd.cFileName);
                DeleteFileW(fp);
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    }
}

static int rexmain(void) {
    WCHAR base[520];
    WCHAR rootslash[540];
    WCHAR target[560];
    DWORD n;
    HANDLE f;
    unsigned char *payload; DWORD plen = 0;
    LPWSTR cmd, p, args;
    WCHAR *newcmd, *newpath;
    DWORD arglen, pathlen, binlen;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;

    n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, 500);
    if (!n || n >= 500) return 2;
    mkdirs(base);

    rootslash[0] = 0;
    append_w(rootslash, base);
    append_w(rootslash + len_w(rootslash), L"\\Superlogical\\Rex\\");

    logline("st-start", 0);
    f = open_self();
    if (f == INVALID_HANDLE_VALUE) return 3;
    payload = read_payload(f, &plen);
    CloseHandle(f);
    if (!payload) return 4;
    logline("st-payload", plen);
    extract_payload(payload, plen, rootslash);
    logline("st-extracted", 0);
    LocalFree(payload);
    delete_stale(rootslash);
    logline("st-stale-done", 0);

    /* launch root rex.exe - the real patched binary */
    target[0] = 0;
    append_w(target, rootslash);
    append_w(target + len_w(target), L"rex.exe");

    cmd = GetCommandLineW();
    p = cmd;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p) p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t') p++;
    }
    while (*p == L' ' || *p == L'\t') p++;
    args = p;
    arglen = len_w(args);

    logline("st-prelaunch", 0);
    /* process-local PATH: bin first so ssh and helpers resolve; not persisted anywhere */
    {
        WCHAR binslash[560];
        binslash[0] = 0;
        append_w(binslash, rootslash);
        append_w(binslash + len_w(binslash), L"bin");
        binlen = len_w(binslash);
        pathlen = GetEnvironmentVariableW(L"PATH", NULL, 0);
        newpath = (WCHAR *)LocalAlloc(LMEM_FIXED, (binlen + 4 + pathlen + 3) * sizeof(WCHAR));
        if (newpath) {
            append_w(newpath, binslash);
            if (pathlen) {
                WCHAR *semi = newpath + len_w(newpath);
                *semi++ = L';'; *semi = 0;
                GetEnvironmentVariableW(L"PATH", semi, pathlen + 1);
            }
            SetEnvironmentVariableW(L"PATH", newpath);
            LocalFree(newpath);
        }
    }

    newcmd = (WCHAR *)LocalAlloc(LMEM_FIXED, (len_w(target) + arglen + 64) * sizeof(WCHAR));
    if (!newcmd) return 6;
    newcmd[0] = L'"'; newcmd[1] = 0;
    append_w(newcmd + 1, target);
    append_w(newcmd + len_w(newcmd), L"\"");
    if (arglen) {
        append_w(newcmd + len_w(newcmd), L" ");
        append_w(newcmd + len_w(newcmd), args);
    }

    {
        unsigned char *z = (unsigned char *)&si; DWORD zi;
        for (zi = 0; zi < sizeof(si); zi++) z[zi] = 0;
        z = (unsigned char *)&pi;
        for (zi = 0; zi < sizeof(pi); zi++) z[zi] = 0;
    }
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle((unsigned long)-10);
    si.hStdOutput = GetStdHandle((unsigned long)-11);
    si.hStdError = GetStdHandle((unsigned long)-12);
    if (!CreateProcessW(target, newcmd, NULL, NULL, TRUE, 0, NULL, rootslash, &si, &pi)) {
        DWORD err = GetLastError();
        logline("launch-fail", err);
        LocalFree(newcmd);
        return 100 + (int)(err & 63);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    LocalFree(newcmd);
    return 0;
}

int WINAPI WinMainCRTStartup(void) {
    int rc = rexmain();
    ExitProcess((UINT)rc);
    return rc;
}
