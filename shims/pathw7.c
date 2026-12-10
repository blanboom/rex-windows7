#include <windows.h>

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

HRESULT WINAPI PathCchRemoveExtension(PWSTR pszPath, SIZE_T cchPath) {
    SIZE_T i, end = 0, slash = 0, dot = 0;
    if (!pszPath || !cchPath) return E_INVALIDARG;
    for (i = 0; i < cchPath; i++) {
        if (pszPath[i] == 0) break;
        end = i + 1;
        if (pszPath[i] == L'\\' || pszPath[i] == L'/') {
            slash = end;
            dot = 0;
        } else if (pszPath[i] == L'.') {
            dot = end - 1;
        }
    }
    if (!end) return S_FALSE;
    if (dot && dot >= slash) {
        pszPath[dot] = 0;
        return S_OK;
    }
    return S_FALSE;
}
