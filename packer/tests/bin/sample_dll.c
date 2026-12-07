
#include <windows.h>
#include <string.h>

static volatile DWORD g_init_cookie = 0;

__declspec(dllexport) int __stdcall test_add(int a, int b) {
    return a + b + (int)(g_init_cookie == 0xCAFEBABEu ? 1 : 0);
}

__declspec(dllexport) const char* __stdcall test_tag(void) {
    return "DLL_UNPACK_OK";
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_init_cookie = 0xCAFEBABEu;
    }
    return TRUE;
}
