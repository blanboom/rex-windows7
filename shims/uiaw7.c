#include <windows.h>

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

HRESULT WINAPI UiaGetReservedMixedAttributeValue(void **value) {
    if (value) *value = NULL;
    return S_OK;
}

HRESULT WINAPI UiaGetReservedNotSupportedValue(void **value) {
    if (value) *value = NULL;
    return S_OK;
}

HRESULT WINAPI UiaHostProviderFromHwnd(HWND hwnd, void **provider) {
    (void)hwnd;
    if (provider) *provider = NULL;
    return S_OK;
}

int WINAPI UiaLookupId(int type, const GUID *guid) {
    (void)type; (void)guid;
    return 0;
}

HRESULT WINAPI UiaRaiseAutomationEvent(void *provider, int id) {
    (void)provider; (void)id;
    return S_OK;
}

HRESULT WINAPI UiaRaiseAutomationPropertyChangedEvent(void *provider, int id, VARIANT old_value, VARIANT new_value) {
    (void)provider; (void)id; (void)old_value; (void)new_value;
    return S_OK;
}

LRESULT WINAPI UiaReturnRawElementProvider(HWND hwnd, WPARAM wparam, LPARAM lparam, void *provider) {
    (void)hwnd; (void)wparam; (void)lparam; (void)provider;
    return 0;
}
