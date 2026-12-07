
#include <windows.h>
#include <stdio.h>
#include <string.h>

__declspec(noinline) int compute_checksum(const char *s) {
    unsigned int h = 0x811c9dc5u;
    for (size_t i = 0; s[i]; i++) {
        h ^= (unsigned char)s[i];
        h *= 0x01000193u;
    }
    return (int)(h & 0x7fffffffu);
}

int main(int argc, char **argv) {
    DWORD pid = GetCurrentProcessId();
    char buf[128];
    const char *msg = (argc > 1) ? argv[1] : "vmp-unpack-ok";
    int cs = compute_checksum(msg);
    snprintf(buf, sizeof(buf), "UNPACK_OK:%s:%08x:pid=%lu\n", msg, (unsigned)cs, (unsigned long)pid);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteFile(hOut, buf, (DWORD)strlen(buf), &written, NULL);
    return (cs ^ 0x12345678) & 0x7f;
}
