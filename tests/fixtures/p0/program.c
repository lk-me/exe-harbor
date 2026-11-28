#include <windows.h>

int main(void) {
    const char receipt[] = "started\n";
    DWORD written;
    HANDLE file = CreateFileW(L"C:\\ExeHarbor P0 launches.txt", FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 5;
    if (!WriteFile(file, receipt, sizeof(receipt) - 1, &written, NULL)) {
        CloseHandle(file);
        return 6;
    }
    CloseHandle(file);
    return MessageBoxW(NULL, L"A Windows application was launched.",
                       L"ExeHarbor P0 Windows fixture", MB_OK) == 0;
}
