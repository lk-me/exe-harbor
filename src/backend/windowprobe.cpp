#include <windows.h>
#include <uiautomationclient.h>
#include <oleauto.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <initializer_list>
#include <iterator>
#include <set>
#include <string>

namespace {

struct Controls {
    bool account = false;
    bool password = false;
    bool server = false;
    bool login = false;
    bool accessible = false;
    HWND previousLabel = nullptr;
    unsigned edits = 0;
};

std::wstring text(HWND window)
{
    wchar_t result[161]{};
    if (window)
        GetWindowTextW(window, result, 161);
    return result;
}

bool contains(std::wstring text, std::initializer_list<const wchar_t *> terms)
{
    std::transform(text.begin(), text.end(), text.begin(), [](wchar_t c) { return std::towlower(c); });
    return std::any_of(terms.begin(), terms.end(), [&](const auto *term) { return text.find(term) != text.npos; });
}

void field(Controls &controls, const std::wstring &label, bool password)
{
    ++controls.edits;
    controls.password |= password;
    controls.account |= !password && contains(label,{L"username",L"user name",L"account",L"email",L"e-mail",
        L"用户名",L"用户名称",L"账号",L"帐号",L"账户",L"邮箱"});
    controls.server |= !password && contains(label,{L"server",L"hostname",L"host name",L"ip address",
        L"服务器",L"服务地址",L"主机地址",L"ip地址",L"ip 地址"});
}

bool loginLabel(const std::wstring &label)
{
    return contains(label,{L"log in",L"login",L"logon",L"sign in",L"authentication",L"连接服务器",
        L"登录",L"登陆",L"身份验证"});
}

std::wstring labelText(HWND window)
{
    wchar_t result[161]{};
    DWORD_PTR length=0;
    if (window)
        SendMessageTimeoutW(window,WM_GETTEXT,161,reinterpret_cast<LPARAM>(result),SMTO_ABORTIFHUNG,150,&length);
    return result;
}

BOOL CALLBACK nativeControl(HWND window, LPARAM argument)
{
    auto &controls=*reinterpret_cast<Controls *>(argument);
    if (!IsWindowVisible(window) || !IsWindowEnabled(window) || controls.edits>=64)
        return TRUE;
    wchar_t name[64]{};
    GetClassNameW(window,name,64);
    if (!_wcsicmp(name,L"Static")) {
        controls.previousLabel=window;
        controls.login |= loginLabel(labelText(window));
    } else if (!_wcsicmp(name,L"Button")) {
        controls.login |= loginLabel(labelText(window));
        controls.previousLabel=nullptr;
    } else if (!_wcsicmp(name,L"Edit") || contains(name,{L"richedit"})) {
        const auto style=GetWindowLongPtrW(window,GWL_STYLE);
        if (!(style & ES_READONLY)) {
            const auto label=controls.previousLabel && GetParent(controls.previousLabel)==GetParent(window)
                ?labelText(controls.previousLabel):std::wstring{};
            field(controls,label,(style & ES_PASSWORD)!=0);
            controls.accessible=true;
        }
        controls.previousLabel=nullptr;
    }
    return TRUE;
}

std::wstring controlName(IUIAutomationElement *element)
{
    BSTR name=nullptr;
    element->get_CurrentName(&name);
    const auto result=name?std::wstring(name, std::min<UINT>(SysStringLen(name),160)):std::wstring{};
    SysFreeString(name);
    return result;
}

void inspectAccessible(IUIAutomation *automation, HWND window, Controls &controls)
{
    if (!automation)
        return;
    IUIAutomationElement *root=nullptr;
    if (FAILED(automation->ElementFromHandle(window,&root)) || !root)
        return;
    VARIANT kind{};
    kind.vt=VT_I4;
    kind.lVal=UIA_EditControlTypeId;
    IUIAutomationCondition *condition=nullptr;
    IUIAutomationElementArray *items=nullptr;
    if (SUCCEEDED(automation->CreatePropertyCondition(UIA_ControlTypePropertyId,kind,&condition)) && condition
            && SUCCEEDED(root->FindAll(TreeScope_Descendants,condition,&items)) && items) {
        controls.accessible=true;
        int length=0;
        items->get_Length(&length);
        Controls accessible;
        for (int i=0;i<std::min(length,64);++i) {
            IUIAutomationElement *element=nullptr;
            if (FAILED(items->GetElement(i,&element)) || !element)
                continue;
            BOOL enabled=FALSE, offscreen=TRUE, password=FALSE;
            element->get_CurrentIsEnabled(&enabled);
            element->get_CurrentIsOffscreen(&offscreen);
            element->get_CurrentIsPassword(&password);
            VARIANT readonly{};
            if (enabled && !offscreen
                    && (FAILED(element->GetCurrentPropertyValue(UIA_ValueIsReadOnlyPropertyId,&readonly))
                        || readonly.vt!=VT_BOOL || readonly.boolVal==VARIANT_FALSE)) {
                std::wstring name;
                IUIAutomationElement *label=nullptr;
                if (!password) {
                    name=controlName(element);
                    if (SUCCEEDED(element->get_CurrentLabeledBy(&label)) && label) {
                        name+=L' '+controlName(label);
                        label->Release();
                    }
                }
                field(accessible,name,password);
            }
            VariantClear(&readonly);
            element->Release();
        }
        controls.edits=std::max(controls.edits,accessible.edits);
        controls.account|=accessible.account;
        controls.password|=accessible.password;
        controls.server|=accessible.server;
    }
    if (items)
        items->Release();
    if (condition)
        condition->Release();
    root->Release();
}

void jsonText(const std::wstring &value)
{
    char data[640]{};
    WideCharToMultiByte(CP_UTF8,0,value.c_str(),-1,data,sizeof(data),nullptr,nullptr);
    std::putchar('"');
    for (const unsigned char *p=reinterpret_cast<const unsigned char *>(data);*p;++p) {
        if (*p<32)
            continue;
        if (*p=='"' || *p=='\\')
            std::putchar('\\');
        std::putchar(*p);
    }
    std::putchar('"');
}

struct Search {
    const wchar_t *entry;
    IUIAutomation *automation;
    unsigned windows = 0;
};

bool whiteClient(HWND window)
{
    RECT area{};
    POINT origin{};
    if (!GetClientRect(window,&area) || area.right<240 || area.bottom<150 || !ClientToScreen(window,&origin))
        return false;
    HDC screen=GetDC(nullptr);
    if (!screen)
        return false;
    unsigned sampled=0, white=0;
    for (int row=1;row<=9;++row) {
        for (int col=1;col<=11;++col) {
            const POINT at{origin.x+area.right*col/12,origin.y+area.bottom*row/10};
            if (GetAncestor(WindowFromPoint(at),GA_ROOT)!=window)
                continue;
            const auto color=GetPixel(screen,at.x,at.y);
            if (color==CLR_INVALID)
                continue;
            ++sampled;
            if (GetRValue(color)>=247 && GetGValue(color)>=247 && GetBValue(color)>=247)
                ++white;
        }
    }
    ReleaseDC(nullptr,screen);
    return sampled>=78 && white*100>=sampled*98;
}

void registrations()
{
    std::set<std::wstring> names;
    for (auto hive : {HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE}) {
        for (const auto view : {KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
            HKEY uninstall=nullptr;
            if (RegOpenKeyExW(hive,L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",0,
                              KEY_READ|view,&uninstall)!=ERROR_SUCCESS)
                continue;
            for (DWORD index=0;index<256;++index) {
                wchar_t child[256];
                DWORD length=std::size(child);
                if (RegEnumKeyExW(uninstall,index,child,&length,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)
                    break;
                HKEY entry=nullptr;
                if (RegOpenKeyExW(uninstall,child,0,KEY_QUERY_VALUE,&entry)!=ERROR_SUCCESS)
                    continue;
                wchar_t name[162]{}, command[2049]{};
                DWORD nameSize=sizeof(name)-sizeof(wchar_t), commandSize=sizeof(command)-sizeof(wchar_t);
                DWORD nameType=0,commandType=0;
                if (RegQueryValueExW(entry,L"DisplayName",nullptr,&nameType,reinterpret_cast<BYTE *>(name),&nameSize)==ERROR_SUCCESS
                        && nameType==REG_SZ
                        && RegQueryValueExW(entry,L"UninstallString",nullptr,&commandType,reinterpret_cast<BYTE *>(command),
                                            &commandSize)==ERROR_SUCCESS
                        && (commandType==REG_SZ || commandType==REG_EXPAND_SZ) && *name && *command)
                    names.emplace(name);
                RegCloseKey(entry);
            }
            RegCloseKey(uninstall);
        }
    }
    std::printf(",\"registrations\":[");
    bool first=true;
    for (const auto &name : names) {
        if (!first)
            std::putchar(',');
        first=false;
        jsonText(name);
    }
    std::putchar(']');
}

BOOL CALLBACK inspectWindow(HWND window, LPARAM argument)
{
    auto &search=*reinterpret_cast<Search *>(argument);
    RECT rect{};
    if (!IsWindowVisible(window) || IsIconic(window) || !GetWindowRect(window,&rect)
            || rect.right-rect.left<64 || rect.bottom-rect.top<40)
        return TRUE;
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process)
        return TRUE;
    wchar_t executable[32768];
    DWORD size=std::size(executable);
    const bool matches=QueryFullProcessImageNameW(process,0,executable,&size) && !_wcsicmp(executable,search.entry);
    CloseHandle(process);
    if (!matches)
        return TRUE;

    const auto title=text(window);
    Controls controls;
    controls.login=loginLabel(title);
    EnumChildWindows(window,nativeControl,reinterpret_cast<LPARAM>(&controls));
    inspectAccessible(search.automation,window,controls);
    const bool error=!_wcsicmp(title.c_str(),L"Error") || contains(title,{L"fatal error",L"application error",L"错误",L"安装失败"});
    const bool blank=!controls.edits && whiteClient(window);
    const bool loading=contains(title,{L"splash",L"loading",L"正在启动",L"加载中"});
    const bool setup=contains(title,{L"installation wizard",L"setup wizard",L"install wizard",L"安装向导"});
    if (search.windows++)
        std::putchar(',');
    std::printf("{\"title\":");
    jsonText(title);
    std::printf(",\"editable\":%u,\"account\":%s,\"password\":%s,\"server\":%s,\"login_hint\":%s,"
                "\"accessible\":%s,\"error\":%s,\"blank\":%s,\"loading\":%s,\"setup\":%s}",controls.edits,controls.account?"true":"false",
                controls.password?"true":"false",controls.server?"true":"false",controls.login?"true":"false",
                controls.accessible?"true":"false",error?"true":"false",blank?"true":"false",loading?"true":"false",
                setup?"true":"false");
    return search.windows<8;
}

}

int wmain(int argc,wchar_t **argv)
{
    if (argc!=2 && (argc!=3 || std::wcscmp(argv[2],L"--native")!=0))
        return 2;
    IUIAutomation *automation=nullptr;
    const auto com=argc==2?CoInitializeEx(nullptr,COINIT_MULTITHREADED):E_FAIL;
    if (SUCCEEDED(com))
        CoCreateInstance(__uuidof(CUIAutomation),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&automation));
    Search search{argv[1],automation};
    std::printf("{\"windows\":[");
    EnumWindows(inspectWindow,reinterpret_cast<LPARAM>(&search));
    std::putchar(']');
    registrations();
    std::printf("}\n");
    if (automation)
        automation->Release();
    if (SUCCEEDED(com))
        CoUninitialize();
    return 0;
}
