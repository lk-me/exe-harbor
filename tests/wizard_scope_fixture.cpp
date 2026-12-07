#include <windows.h>
#include <string>
#ifndef CASE_ID
#define CASE_ID 0
#endif
LRESULT CALLBACK proc(HWND w,UINT m,WPARAM wp,LPARAM lp){if(m==WM_COMMAND && LOWORD(wp)==101){DestroyWindow(w);return 0;}if(m==WM_DESTROY){PostQuitMessage(0);return 0;}return DefWindowProcW(w,m,wp,lp);}
int WINAPI WinMain(HINSTANCE h,HINSTANCE,LPSTR,int){
 WNDCLASSW cls{};cls.hInstance=h;cls.lpszClassName=L"TWizardForm";cls.lpfnWndProc=proc;RegisterClassW(&cls);
 HWND w=CreateWindowW(cls.lpszClassName,L"Example Setup",WS_OVERLAPPEDWINDOW|WS_VISIBLE,120,100,500,380,0,0,h,0);
 CreateWindowW(L"STATIC",CASE_ID==5?L"Choose a feature":L"Who should this application be installed for?",WS_CHILD|WS_VISIBLE,20,20,430,30,w,0,h,0);
 HWND panel=CreateWindowW(L"STATIC",L"",WS_CHILD|WS_VISIBLE,20,60,430,140,w,0,h,0);
 HWND all=CreateWindowW(L"BUTTON",L"Anyone who uses this computer (&all users)",WS_CHILD|WS_VISIBLE|WS_GROUP|BS_AUTORADIOBUTTON,10,10,380,26,panel,(HMENU)201,h,0);
 wchar_t user[256]={};DWORD len=256;GetUserNameW(user,&len);std::wstring label=CASE_ID==7?L"Only for me (someone-else)":L"Only for &me ("+std::wstring(user)+L")";
 HWND cur=CreateWindowW(L"BUTTON",label.c_str(),WS_CHILD|WS_VISIBLE|BS_AUTORADIOBUTTON,10,42,380,26,CASE_ID==6?w:panel,(HMENU)202,h,0);
 if(CASE_ID==0 || CASE_ID==3 || CASE_ID==4 || CASE_ID==5 || CASE_ID==6 || CASE_ID==7)SendMessageW(cur,BM_SETCHECK,BST_CHECKED,0);
 if(CASE_ID==1)SendMessageW(all,BM_SETCHECK,BST_CHECKED,0);
 if(CASE_ID==3)CreateWindowW(L"BUTTON",L"Install extra software",WS_CHILD|WS_VISIBLE|BS_AUTOCHECKBOX,10,75,250,26,panel,(HMENU)203,h,0);
 if(CASE_ID==4)CreateWindowW(L"BUTTON",L"Another scope",WS_CHILD|WS_VISIBLE|BS_AUTORADIOBUTTON,10,105,250,26,panel,(HMENU)204,h,0);
 CreateWindowW(L"BUTTON",L"&Install",WS_CHILD|WS_VISIBLE|BS_DEFPUSHBUTTON,310,280,75,24,w,(HMENU)101,h,0);
 CreateWindowW(L"BUTTON",L"Cancel",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,390,280,75,24,w,(HMENU)102,h,0);
 DWORD end=GetTickCount()+7000;MSG msg{};while(GetTickCount()<end){while(PeekMessageW(&msg,0,0,0,PM_REMOVE)){if(msg.message==WM_QUIT)return 0;TranslateMessage(&msg);DispatchMessageW(&msg);}Sleep(25);}return 9;
}
