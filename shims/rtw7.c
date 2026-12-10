#include <windows.h>

typedef struct HSTRINGDATA {
    UINT32 length;
    WCHAR data[1];
} HSTRINGDATA;

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

BOOL WINAPI RoOriginateError(HRESULT error, PVOID message) {
    (void)error; (void)message;
    return TRUE;
}

BOOL WINAPI RoOriginateErrorW(HRESULT error, DWORD cchMax, PCWSTR message) {
    (void)error; (void)cchMax; (void)message;
    return TRUE;
}

HRESULT WINAPI RoRegisterActivationFactories(PVOID activatableClassIds, PVOID activationFactories, UINT32 count, PVOID *cookie) {
    (void)activatableClassIds; (void)activationFactories; (void)count;
    if (cookie) *cookie = NULL;
    return S_OK;
}

VOID WINAPI RoRevokeActivationFactories(PVOID cookie) {
    (void)cookie;
}

HRESULT WINAPI WindowsCreateString(PCWSTR sourceString, UINT32 length, PVOID *string) {
    HSTRINGDATA *s;
    UINT32 i;
    if (!string) return E_INVALIDARG;
    if (!sourceString && length) return E_INVALIDARG;
    s = (HSTRINGDATA *)LocalAlloc(LMEM_FIXED, sizeof(HSTRINGDATA) + (length + 1) * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY;
    s->length = length;
    for (i = 0; i < length; i++) s->data[i] = sourceString[i];
    s->data[length] = 0;
    *string = s;
    return S_OK;
}

HRESULT WINAPI WindowsDeleteString(PVOID string) {
    if (string) LocalFree(string);
    return S_OK;
}

PCWSTR WINAPI WindowsGetStringRawBuffer(PVOID string, UINT32 *length) {
    HSTRINGDATA *s = (HSTRINGDATA *)string;
    if (!s) {
        if (length) *length = 0;
        return L"";
    }
    if (length) *length = s->length;
    return s->data;
}

BOOL WINAPI WindowsStringHasEmbeddedNull(PVOID string, BOOL *hasEmbeddedNull) {
    HSTRINGDATA *s = (HSTRINGDATA *)string;
    UINT32 i;
    BOOL found = FALSE;
    if (s) {
        for (i = 0; i < s->length; i++) {
            if (!s->data[i]) { found = TRUE; break; }
        }
    }
    if (hasEmbeddedNull) *hasEmbeddedNull = found;
    return TRUE;
}

BOOL WINAPI WindowsIsStringEmpty(PVOID string) {
    HSTRINGDATA *s = (HSTRINGDATA *)string;
    return !s || !s->length;
}
