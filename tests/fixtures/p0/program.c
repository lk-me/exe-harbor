#include <windows.h>

#if defined(LOGIN_FIELDS) || defined(LOGIN_SERVER_FIELD) || defined(WHITE_VIEW)
static LRESULT CALLBACK dialog(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window,message,wparam,lparam);
}

static int login(void) {
    HINSTANCE instance=GetModuleHandleW(NULL);
    WNDCLASSW cls={0};
    cls.lpfnWndProc=dialog;
    cls.hInstance=instance;
    cls.lpszClassName=L"HarborLoginFixture";
#ifdef WHITE_VIEW
    cls.hbrBackground=GetStockObject(WHITE_BRUSH);
#endif
    RegisterClassW(&cls);
    HWND window=CreateWindowExW(0,cls.lpszClassName,
#ifdef WHITE_VIEW
        L"ExeHarbor blank test",
#else
        L"ExeHarbor test sign in",
#endif
        WS_OVERLAPPEDWINDOW,
        80,80,420,260,NULL,NULL,instance,NULL);
    if (!window) return 7;
#ifdef WHITE_VIEW
    // The visible window intentionally has no client content.
#elif defined(LOGIN_SERVER_FIELD)
    CreateWindowW(L"Static",L"Server IP address",WS_CHILD|WS_VISIBLE,20,15,150,22,window,NULL,instance,NULL);
    CreateWindowExW(WS_EX_CLIENTEDGE,L"Edit",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP,20,38,240,26,window,NULL,instance,NULL);
#elif defined(LOGIN_COMBO_FIELDS)
    WNDCLASSW caption={0};
    if (!GetClassInfoW(NULL,L"Static",&caption)) return 9;
    caption.hInstance=instance;
    caption.lpszClassName=L"HarborStaticText";
    if (!RegisterClassW(&caption)) return 10;
#ifdef UNRELATED_CAPTION
    const wchar_t *label=L"Workspace:";
#else
    const wchar_t *label=L"Username:";
#endif
    CreateWindowW(caption.lpszClassName,label,WS_CHILD|WS_VISIBLE,20,15,196,16,window,NULL,instance,NULL);
    CreateWindowW(L"ComboBox",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|CBS_DROPDOWN,20,33,175,80,window,NULL,instance,NULL);
    CreateWindowExW(WS_EX_CLIENTEDGE,L"Edit",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_PASSWORD,
        20,85,175,21,window,NULL,instance,NULL);
    CreateWindowW(L"Button",L"Sign In",WS_CHILD|WS_VISIBLE|WS_DISABLED,20,121,80,24,window,NULL,instance,NULL);
#else
    CreateWindowW(L"Static",L"Username",WS_CHILD|WS_VISIBLE,20,15,150,22,window,NULL,instance,NULL);
    CreateWindowExW(WS_EX_CLIENTEDGE,L"Edit",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP,20,38,240,26,window,NULL,instance,NULL);
    CreateWindowW(L"Static",L"Password",WS_CHILD|WS_VISIBLE,20,75,150,22,window,NULL,instance,NULL);
    CreateWindowExW(WS_EX_CLIENTEDGE,L"Edit",L"",WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_PASSWORD,
        20,98,240,26,window,NULL,instance,NULL);
#endif
    ShowWindow(window,SW_SHOW);
    MSG message;
    while (GetMessageW(&message,NULL,0,0)>0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return 0;
}
#endif

int main(void) {
#ifdef START_DELAY_MS
    Sleep(START_DELAY_MS);
#endif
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
#if defined(LOGIN_FIELDS) || defined(LOGIN_SERVER_FIELD) || defined(WHITE_VIEW)
    return login();
#elif defined(LOGIN_TITLE_ONLY)
    return MessageBoxW(NULL, L"No editable fields.",L"ExeHarbor test sign in",MB_OK)==0;
#elif defined(WIZARD_ONLY)
    return MessageBoxW(NULL,L"The installer needs user interaction.",L"ExeHarbor Setup Wizard",MB_OK)==0;
#else
    return MessageBoxW(NULL, L"A Windows application was launched.",
                       L"ExeHarbor P0 Windows fixture", MB_OK) == 0;
#endif
}
