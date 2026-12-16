/* api-ms-win-core-synch-l1-2-0 self-contained Win7 shim.
 * WaitOnAddress/Wake* implemented locally (Win7 lacks them);
 * Sleep/SleepEx exported as kernel32 forwarders via the .def file. */
#include <windows.h>

typedef struct WAITER {
    struct WAITER *next;
    VOID *address;
    CONDITION_VARIABLE cv;
    LONG signaled;
} WAITER;

static CRITICAL_SECTION g_wait_lock;
static WAITER *g_waiters;
static int g_lock_ready = 0;

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_wait_lock);
        g_lock_ready = 1;
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_lock_ready) DeleteCriticalSection(&g_wait_lock);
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

BOOL WINAPI WaitOnAddressImpl(volatile VOID *Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds) {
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

VOID WINAPI WakeByAddressSingleImpl(PVOID Address) {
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

VOID WINAPI WakeByAddressAllImpl(PVOID Address) {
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
