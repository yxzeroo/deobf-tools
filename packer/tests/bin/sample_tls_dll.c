
#include <windows.h>

static volatile DWORD g_tls_ran = 0;
static volatile DWORD g_dll_ran = 0;

void NTAPI my_tls_cb(PVOID h, DWORD reason, PVOID res) {
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_ran = 0x1337BEEFu;
    }
}

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:p_my_tls_cb")
#pragma const_seg(".CRT$XLB")
EXTERN_C const PIMAGE_TLS_CALLBACK p_my_tls_cb = my_tls_cb;
#pragma const_seg()

__declspec(dllexport) DWORD __stdcall test_tls_state(void) {
    return (g_tls_ran == 0x1337BEEFu ? 0x10 : 0) | (g_dll_ran == 0xCAFEBABEu ? 0x01 : 0);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_dll_ran = 0xCAFEBABEu;
    }
    return TRUE;
}
