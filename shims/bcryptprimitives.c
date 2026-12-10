#include <windows.h>

typedef long NTSTATUS;
typedef NTSTATUS (WINAPI *BCryptGenRandomFn)(void *, unsigned char *, unsigned long, unsigned long);

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

BOOL WINAPI ProcessPrng(unsigned char *data, unsigned long len) {
    HMODULE bcrypt;
    BCryptGenRandomFn gen;
    NTSTATUS st;
    if (!data && len) return FALSE;
    bcrypt = LoadLibraryW(L"bcrypt.dll");
    if (!bcrypt) return FALSE;
    gen = (BCryptGenRandomFn)GetProcAddress(bcrypt, "BCryptGenRandom");
    if (!gen) return FALSE;
    st = gen(NULL, data, len, 2);
    if (st == 0) return TRUE;
    {
        typedef NTSTATUS (WINAPI *OpenFn)(void **, const wchar_t *, const wchar_t *, unsigned long);
        typedef NTSTATUS (WINAPI *CloseFn)(void *, unsigned long);
        OpenFn openfn = (OpenFn)GetProcAddress(bcrypt, "BCryptOpenAlgorithmProvider");
        CloseFn closefn = (CloseFn)GetProcAddress(bcrypt, "BCryptCloseAlgorithmProvider");
        void *alg = NULL;
        if (!openfn || openfn(&alg, L"RNG", NULL, 0) != 0) return FALSE;
        st = gen(alg, data, len, 0);
        if (closefn) closefn(alg, 0);
        return st == 0;
    }
}

VOID WINAPI ProcessPrngGuid(void) {
}
