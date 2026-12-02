#include <windows.h>
#include <msiquery.h>
#include <propidl.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <uiautomationclient.h>
#include <oleauto.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <initializer_list>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

struct Controls {
    bool missingRuntime=false;
    bool account = false;
    bool password = false;
    bool server = false;
    bool login = false;
    bool accessible = false;
    bool installButton = false;
    bool editorReady = false;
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

std::wstring buttonLabel(std::wstring label);

BOOL CALLBACK nativeControl(HWND window, LPARAM argument)
{
    auto &controls=*reinterpret_cast<Controls *>(argument);
    if (!IsWindowVisible(window) || !IsWindowEnabled(window) || controls.edits>=64)
        return TRUE;
    wchar_t name[64]{};
    GetClassNameW(window,name,64);
    if (!_wcsicmp(name,L"Static")) {
        controls.previousLabel=window;
        const auto label=labelText(window);
        controls.login |= loginLabel(label);
        controls.missingRuntime |= contains(label,{L"you must install .net to run this application",
            L"you must install or update .net to run this application"});
    } else if (!_wcsicmp(name,L"Button")) {
        const auto label=buttonLabel(labelText(window));
        controls.login |= loginLabel(label);
        controls.installButton |= label==L"install" || label==L"安装";
        controls.previousLabel=nullptr;
    } else if (!_wcsicmp(name,L"Scintilla")) {
        // An empty document can fill the client area with white pixels. Query the editor without reading its text.
        constexpr UINT getLineCount = 2154; // SCI_GETLINECOUNT
        DWORD_PTR lines=0;
        RECT area{};
        if (GetClientRect(window,&area) && area.right>=120 && area.bottom>=40
                && SendMessageTimeoutW(window,getLineCount,0,0,SMTO_ABORTIFHUNG,150,&lines) && lines>=1)
            controls.editorReady=true;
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

// Match the executable itself. A similarly named Run value or a live helper is insufficient.
bool registeredBackgroundEntry(const wchar_t *entry)
{
    const std::wstring expected(entry);
    if (expected.size()<4)
        return false;
    for (const auto hive : {HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE}) {
        for (const auto view : {KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
            HKEY key=nullptr;
            if (RegOpenKeyExW(hive,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,
                              KEY_QUERY_VALUE|view,&key)!=ERROR_SUCCESS)
                continue;
            bool found=false;
            for (DWORD index=0;index<512 && !found;++index) {
                wchar_t name[256]{},line[4096]{};
                DWORD names=std::size(name),bytes=sizeof(line)-sizeof(wchar_t),type=0;
                const auto rc=RegEnumValueW(key,index,name,&names,nullptr,&type,reinterpret_cast<BYTE *>(line),&bytes);
                if (rc==ERROR_NO_MORE_ITEMS)
                    break;
                if (rc!=ERROR_SUCCESS || type!=REG_SZ)
                    continue;
                const wchar_t *start=line;
                while (*start && std::iswspace(*start))
                    ++start;
                const bool quoted=*start==L'"';
                if (quoted)
                    ++start;
                if (_wcsnicmp(start,entry,expected.size())!=0)
                    continue;
                const auto end=start+expected.size();
                found=quoted?(*end==L'"' && (!end[1] || std::iswspace(end[1]))):(!*end || std::iswspace(*end));
            }
            RegCloseKey(key);
            if (found)
                return true;
        }
    }
    return false;
}

bool stableEntryProcess(const wchar_t *entry,DWORD pid)
{
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process)
        return false;
    wchar_t image[32768]{};
    DWORD size=std::size(image);
    FILETIME created{},end{},kernel{},user{},now{};
    GetSystemTimeAsFileTime(&now);
    bool verified=false;
    if (QueryFullProcessImageNameW(process,0,image,&size) && !_wcsicmp(entry,image)
            && GetProcessTimes(process,&created,&end,&kernel,&user)) {
        ULARGE_INTEGER since{},current{};
        since.LowPart=created.dwLowDateTime;
        since.HighPart=created.dwHighDateTime;
        current.LowPart=now.dwLowDateTime;
        current.HighPart=now.dwHighDateTime;
        verified=current.QuadPart>=since.QuadPart && current.QuadPart-since.QuadPart>=50000000ULL;
    }
    CloseHandle(process);
    return verified;
}

struct ServiceAttempt {
    std::wstring name;
    DWORD state=0;
    DWORD exitCode=0;
};

bool awaitInstalledService(SC_HANDLE manager,const wchar_t *name,const wchar_t *entry,DWORD initialState,ServiceAttempt &attempt)
{
    SC_HANDLE service=OpenServiceW(manager,name,SERVICE_QUERY_CONFIG|SERVICE_START|SERVICE_QUERY_STATUS);
    if (!service)
        return false;
    std::vector<BYTE> buffer(8192);
    DWORD needed=0;
    const auto config=reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buffer.data());
    bool matches=false;
    if (QueryServiceConfigW(service,config,static_cast<DWORD>(buffer.size()),&needed)
            && config->lpBinaryPathName && config->dwStartType!=SERVICE_DISABLED) {
        wchar_t expanded[32768]{};
        const auto length=ExpandEnvironmentStringsW(config->lpBinaryPathName,expanded,std::size(expanded));
        if (length && length<std::size(expanded)) {
            const bool quoted=*expanded==L'"';
            const wchar_t *start=expanded+(quoted?1:0);
            const auto size=std::wcslen(entry);
            if (!_wcsnicmp(start,entry,size)) {
                const wchar_t *end=start+size;
                matches=quoted?*end==L'"' && (!end[1] || std::iswspace(end[1])):(!*end || std::iswspace(*end));
            }
        }
    }
    bool ready=false;
    if (matches) {
        attempt.name=name;
        attempt.state=initialState;
    }
    if (matches && (initialState!=SERVICE_STOPPED || StartServiceW(service,0,nullptr) || GetLastError()==ERROR_SERVICE_ALREADY_RUNNING)) {
        const auto start=GetTickCount64();
        SERVICE_STATUS_PROCESS state{};
        while (GetTickCount64()-start<9000 && QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,
                reinterpret_cast<BYTE *>(&state),sizeof(state),&needed)) {
            attempt.state=state.dwCurrentState;
            attempt.exitCode=state.dwWin32ExitCode;
            if (state.dwCurrentState==SERVICE_RUNNING && stableEntryProcess(entry,state.dwProcessId)) {
                ready=true;
                break;
            }
            if (state.dwCurrentState==SERVICE_STOPPED) break;
            Sleep(250);
        }
    }
    CloseServiceHandle(service);
    return ready;
}

std::wstring runningOwnService(const wchar_t *entry,bool startStopped,ServiceAttempt &attempt)
{
    SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ENUMERATE_SERVICE|SC_MANAGER_CONNECT);
    if (!manager)
        return {};
    // Only accept a service that owns its process and whose PID really executes this entry.
    std::vector<BYTE> buffer(256*1024);
    DWORD needed=0,count=0,resume=0;
    std::wstring service;
    do {
        const bool complete=EnumServicesStatusExW(manager,SC_ENUM_PROCESS_INFO,SERVICE_WIN32_OWN_PROCESS,
             startStopped?SERVICE_STATE_ALL:SERVICE_ACTIVE,buffer.data(),static_cast<DWORD>(buffer.size()),&needed,&count,&resume,nullptr);
        if (!complete && GetLastError()!=ERROR_MORE_DATA)
            break;
        const auto rows=reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW *>(buffer.data());
        for (DWORD i=0;i<count;++i) {
            const auto &status=rows[i].ServiceStatusProcess;
            if ((status.dwCurrentState==SERVICE_RUNNING && status.dwProcessId && stableEntryProcess(entry,status.dwProcessId))
                    || (startStopped && (status.dwCurrentState==SERVICE_STOPPED || status.dwCurrentState==SERVICE_START_PENDING
                                         || status.dwCurrentState==SERVICE_RUNNING)
                        && awaitInstalledService(manager,rows[i].lpServiceName,entry,status.dwCurrentState,attempt))) {
                service=rows[i].lpServiceName;
                break;
            }
        }
        if (complete || !count || !service.empty())
            break;
    } while (resume);
    CloseServiceHandle(manager);
    return service;
}

bool activeBackgroundEntry(const wchar_t *entry)
{
    if (!registeredBackgroundEntry(entry))
        return false;
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (snapshot==INVALID_HANDLE_VALUE)
        return false;
    PROCESSENTRY32W item{};
    item.dwSize=sizeof(item);
    const auto slash=std::wcsrchr(entry,L'\\');
    const auto name=slash?slash+1:entry;
    bool verified=false;
    for (BOOL more=Process32FirstW(snapshot,&item);more && !verified;more=Process32NextW(snapshot,&item)) {
        if (_wcsicmp(name,item.szExeFile)!=0)
            continue;
        verified=stableEntryProcess(entry,item.th32ProcessID);
    }
    CloseHandle(snapshot);
    return verified;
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
    wchar_t windowClass[64]{};
    GetClassNameW(window,windowClass,64);
    const bool runtimeDialog=controls.missingRuntime && !_wcsicmp(windowClass,L"#32770");
    const bool namedError=title.size()>6 && !_wcsicmp(title.c_str()+title.size()-6,L" Error");
    const bool error=runtimeDialog || namedError || !_wcsicmp(title.c_str(),L"Error") || contains(title,{L"fatal error",L"application error",L"错误",L"安装失败"});
    const bool blank=!controls.edits && !controls.editorReady && whiteClient(window);
    const bool loading=contains(title,{L"splash",L"loading",L"正在启动",L"加载中"});
    const bool setup=contains(title,{L"installation wizard",L"setup wizard",L"install wizard",L"安装向导"})
        || (controls.installButton && contains(L' '+title,{L" setup",L" installer",L"安装程序"}));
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

std::wstring buttonLabel(std::wstring label)
{
    label.erase(std::remove(label.begin(),label.end(),L'&'),label.end());
    while (!label.empty() && (std::iswspace(label.back()) || label.back()==L'>'))
        label.pop_back();
    if (label.size()>=3 && label.back()==L')' && label[label.size()-3]==L'('
            && std::iswalpha(label[label.size()-2]))
        label.resize(label.size()-3);
    const auto first=label.find_first_not_of(L" \t<");
    const auto last=label.find_last_not_of(L" \t");
    if (first==label.npos || first>last)
        return {};
    label=label.substr(first,last-first+1);
    std::transform(label.begin(),label.end(),label.begin(),[](wchar_t c) { return std::towlower(c); });
    return label;
}

struct WizardPage {
    HWND button = nullptr;
    const char *action = nullptr;
    std::wstring contents;
    unsigned controls = 0;
    bool navigation = false;
    bool manual = false;
};

BOOL CALLBACK wizardControl(HWND window,LPARAM argument)
{
    auto &page=*reinterpret_cast<WizardPage *>(argument);
    if (!IsWindowVisible(window))
        return TRUE;
    if (++page.controls>128) {
        page.manual=true;
        return FALSE;
    }
    wchar_t name[64]{};
    GetClassNameW(window,name,64);
    const auto style=GetWindowLongPtrW(window,GWL_STYLE);
    const bool enabled=IsWindowEnabled(window);
    if (enabled && ((!_wcsicmp(name,L"Edit") && !(style&ES_READONLY))
                 || !_wcsicmp(name,L"ComboBox") || !_wcsicmp(name,L"ListBox")
                 || !_wcsicmp(name,L"SysTreeView32") || !_wcsicmp(name,L"ThunderRT6TextBox")
                 || !_wcsicmp(name,L"ThunderRT6ComboBox") || !_wcsicmp(name,L"ThunderRT6ListBox")))
        page.manual=true;
    if (!_wcsicmp(name,L"Static") || !_wcsicmp(name,L"TNewStaticText") || !_wcsicmp(name,L"ThunderRT6Label")) {
        const auto label=labelText(window);
        page.contents+=L'\n'+label;
        page.manual|=contains(label,{L"license agreement",L"terms and conditions",L"accept the terms",
                                     L"许可协议",L"许可证协议",L"使用条款",L"同意协议"});
    }
    if (!_wcsicmp(name,L"ThunderRT6CheckBox") || !_wcsicmp(name,L"ThunderRT6OptionButton")) {
        page.manual|=enabled;
        return TRUE;
    }
    if (_wcsicmp(name,L"Button") && _wcsicmp(name,L"TNewButton") && _wcsicmp(name,L"ThunderRT6CommandButton"))
        return TRUE;
    const auto label=buttonLabel(labelText(window));
    page.contents+=L'\n'+label;
    page.navigation|=label==L"cancel" || label==L"back" || label==L"取消" || label==L"上一步" || label==L"返回";
    if (!enabled)
        return TRUE;
    const auto type=style&BS_TYPEMASK;
    if (type==BS_CHECKBOX || type==BS_AUTOCHECKBOX || type==BS_RADIOBUTTON || type==BS_AUTORADIOBUTTON
            || type==BS_3STATE || type==BS_AUTO3STATE) {
        page.manual=true;
        return TRUE;
    }
    const char *action=label==L"next" || label==L"下一步" ? "next"
        : label==L"install" || label==L"安装" ? "install"
        : label==L"finish" || label==L"完成" ? "finish" : nullptr;
    if (action) {
        page.manual|=page.button!=nullptr;
        page.button=window;
        page.action=action;
    }
    return TRUE;
}

struct InstallerWindows {
    const std::set<DWORD> &processes;
    HWND window = nullptr;
    DWORD owner = 0;
    unsigned count = 0;
};

std::set<DWORD> installerProcesses(DWORD root)
{
    std::set<DWORD> tree{root};
    const HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (snapshot==INVALID_HANDLE_VALUE)
        return tree;
    PROCESSENTRY32W entry{};
    entry.dwSize=sizeof(entry);
    std::vector<std::pair<DWORD,DWORD>> parents;
    for (BOOL more=Process32FirstW(snapshot,&entry);more;more=Process32NextW(snapshot,&entry))
        parents.emplace_back(entry.th32ProcessID,entry.th32ParentProcessID);
    CloseHandle(snapshot);
    size_t previous;
    do {
        previous=tree.size();
        for (const auto &[process,parent] : parents)
            if (tree.count(parent))
                tree.insert(process);
    } while (tree.size()!=previous);
    return tree;
}

BOOL CALLBACK installerWindow(HWND window,LPARAM argument)
{
    auto &windows=*reinterpret_cast<InstallerWindows *>(argument);
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    RECT bounds{};
    if (windows.processes.count(pid) && IsWindowVisible(window) && !IsIconic(window)
            && GetWindowRect(window,&bounds) && bounds.right-bounds.left>=64 && bounds.bottom-bounds.top>=40) {
        windows.window=window;
        windows.owner=pid;
        ++windows.count;
    }
    return windows.count<2;
}

std::wstring quoteArgument(const std::wstring &argument)
{
    // msiexec interprets quotes around options such as /qn as part of the option.
    if (!argument.empty() && argument.find_first_of(L" \t\r\n\"")==argument.npos)
        return argument;
    std::wstring quoted=L"\"";
    size_t slashes=0;
    for (wchar_t character : argument) {
        if (character==L'\\') {
            ++slashes;
            continue;
        }
        quoted.append(character==L'"'?slashes*2+1:slashes,L'\\');
        quoted+=character;
        slashes=0;
    }
    quoted.append(slashes*2,L'\\');
    return quoted+L'"';
}

std::wstring msiExecutable()
{
    wchar_t system[MAX_PATH]{};
    const auto length=GetSystemDirectoryW(system,MAX_PATH);
    return length && length<MAX_PATH?std::wstring(system)+L"\\msiexec.exe":std::wstring{};
}

int installerExitCode(HANDLE process,bool msi)
{
    DWORD result=1;
    const bool known=GetExitCodeProcess(process,&result);
    CloseHandle(process);
    if (known)
        std::printf("exeharbor %s exit=%lu\n",msi?"msiexec":"installer",result);
    return static_cast<int>(result);
}

int runSetup(int argc,wchar_t **argv,bool msi)
{
    const auto program=msi?msiExecutable():std::wstring(argv[2]);
    if (program.empty())
        return 2;
    auto arguments=quoteArgument(program);
    if (msi)
        arguments+=L" /i";
    for (int index=msi?2:3;index<argc;++index)
        arguments+=L' '+quoteArgument(argv[index]);
    STARTUPINFOW startup{};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(),arguments.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&process)) {
        std::fprintf(stderr,"installer start error=%lu\n",GetLastError());
        return 2;
    }
    CloseHandle(process.hThread);
    if (WaitForSingleObject(process.hProcess,INFINITE)!=WAIT_OBJECT_0) {
        CloseHandle(process.hProcess);
        return 2;
    }
    return installerExitCode(process.hProcess,msi);
}

int driveInstaller(const std::wstring &file,bool msi)
{
    std::setvbuf(stdout,nullptr,_IONBF,0);
    if (file.empty() || file.find_first_of(L"\"\r\n")!=file.npos)
        return 2;
    const auto program=msi?msiExecutable():file;
    if (program.empty())
        return 2;
    std::wstring arguments=L'"'+program+L'"';
    if (msi)
        arguments+=L" /i \""+file+L"\" /norestart";
    const auto separator=file.find_last_of(L"\\/");
    const auto folder=separator==file.npos?std::wstring{}:file.substr(0,separator+1);
    STARTUPINFOW startup{};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(),arguments.data(),nullptr,nullptr,TRUE,0,nullptr,
                        folder.empty()?nullptr:folder.c_str(),&startup,&process)) {
        std::fprintf(stderr,"wizard start error=%lu\n",GetLastError());
        return 2;
    }
    CloseHandle(process.hThread);
    HWND previous=nullptr, clicked=nullptr;
    std::wstring lastPage, clickedPage;
    unsigned actions=0;
    bool paused=false;
    while (WaitForSingleObject(process.hProcess,300)==WAIT_TIMEOUT) {
        const auto processes=installerProcesses(process.dwProcessId);
        InstallerWindows windows{processes};
        EnumWindows(installerWindow,reinterpret_cast<LPARAM>(&windows));
        if (windows.count!=1 || !IsWindowEnabled(windows.window)) {
            previous=nullptr;
            continue;
        }
        wchar_t name[64]{};
        GetClassNameW(windows.window,name,64);
        const auto title=text(windows.window);
        const bool legacyWizard=!_wcsicmp(name,L"ThunderRT6FormDC") && contains(title,{L"install",L"setup",L"安装"});
        if (_wcsicmp(name,L"#32770") && _wcsicmp(name,L"TWizardForm")
                && _wcsicmp(name,L"MsiDialogCloseClass") && _wcsicmp(name,L"MsiDialogNoCloseClass") && !legacyWizard) {
            previous=nullptr;
            continue;
        }
        WizardPage page;
        page.contents=title;
        page.manual=contains(page.contents,{L"license agreement",L"许可协议"});
        EnumChildWindows(windows.window,wizardControl,reinterpret_cast<LPARAM>(&page));
        if (page.manual!=paused)
            std::puts(page.manual?"wizard paused=manual_input":"wizard resumed");
        paused=page.manual;
        if (!page.manual && page.navigation && page.button && actions<24
                && page.button==previous && page.contents==lastPage
                && (page.button!=clicked || page.contents!=clickedPage)) {
            DWORD owner=0;
            GetWindowThreadProcessId(page.button,&owner);
            if (owner==windows.owner && IsWindowVisible(page.button) && IsWindowEnabled(page.button)) {
                clicked=page.button;
                clickedPage=page.contents;
                ++actions;
                DWORD_PTR reply=0;
                if (SendMessageTimeoutW(page.button,BM_CLICK,0,0,SMTO_ABORTIFHUNG,1000,&reply))
                    std::printf("wizard action=%s\n",page.action);
            }
        }
        previous=page.button;
        lastPage=page.contents;
        std::fflush(stdout);
    }
    return installerExitCode(process.hProcess,msi);
}

int msiSummary(const wchar_t *file)
{
    MSIHANDLE summary=0;
    if (MsiGetSummaryInformationW(0,file,0,&summary)!=ERROR_SUCCESS)
        return 2;
    wchar_t platform[128]{};
    DWORD length=128;
    UINT type=0;
    INT minimum=0;
    const bool x64=MsiSummaryInfoGetPropertyW(summary,PIDSI_TEMPLATE,&type,nullptr,nullptr,platform,&length)==ERROR_SUCCESS
        && type==VT_LPSTR && (_wcsicmp(platform,L"x64")==0 || _wcsnicmp(platform,L"x64;",4)==0);
    const bool valid=MsiSummaryInfoGetPropertyW(summary,PIDSI_PAGECOUNT,&type,&minimum,nullptr,nullptr,nullptr)==ERROR_SUCCESS
        && type==VT_I4 && minimum>0;
    MsiCloseHandle(summary);
    if (!x64 || !valid)
        return 2;
    std::printf("{\"msi_platform\":\"x64\",\"msi_minimum_installer\":%d}\n",minimum);
    return 0;
}

int desktopLinks(int argc,wchar_t **argv)
{
    if (FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))
        return 2;
    std::printf("{\"targets\":[");
    bool first=true;
    for (int i=2;i<argc;++i) {
        IShellLinkW *link=nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&link))))
            continue;
        IPersistFile *file=nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&file)))) {
            wchar_t target[MAX_PATH]{},arguments[2048]{};
            if (SUCCEEDED(file->Load(argv[i],STGM_READ))
                    && link->GetArguments(arguments,std::size(arguments))==S_OK && !arguments[0]
                    && link->GetPath(target,std::size(target),nullptr,SLGP_RAWPATH)==S_OK && target[0]) {
                if (!first) std::putchar(',');
                jsonText(target);
                first=false;
            }
            file->Release();
        }
        link->Release();
    }
    std::puts("]}");
    CoUninitialize();
    return 0;
}

std::wstring recordText(MSIHANDLE record,unsigned field);

using InstallerDirectories=std::map<std::wstring,std::wstring>;

InstallerDirectories installerDirectories(MSIHANDLE db)
{
    InstallerDirectories parents;
    MSIHANDLE raw=0;
    if (MsiDatabaseOpenViewW(db,L"SELECT `Directory`,`Directory_Parent` FROM `Directory`",&raw)!=ERROR_SUCCESS)
        return parents;
    PMSIHANDLE view=raw;
    if (MsiViewExecute(view,0)!=ERROR_SUCCESS)
        return parents;
    for (unsigned i=0;i<8192;++i) {
        MSIHANDLE item=0;
        if (MsiViewFetch(view,&item)!=ERROR_SUCCESS)
            break;
        PMSIHANDLE row=item;
        parents.emplace(recordText(row,1),recordText(row,2));
    }
    return parents;
}

int shortcutPriority(std::wstring directory,const InstallerDirectories &parents)
{
    for (int depth=0;depth<16;++depth) {
        if (directory==L"DesktopFolder") return 40-depth;
        if (directory==L"ProgramMenuFolder" || directory==L"StartMenuFolder") return 20-depth;
        if (directory==L"StartupFolder") break;
        const auto found=parents.find(directory);
        if (found==parents.end() || found->second==directory) break;
        directory=found->second;
    }
    return 0;
}

// Desktop shortcuts may name an installed file or advertise a feature's component.
void printDesktopFile(MSIHANDLE view,MSIHANDLE params,bool &first,int priority)
{
    if (!view || MsiViewExecute(view,params)!=ERROR_SUCCESS)
        return;
    MSIHANDLE entry=0;
    if (MsiViewFetch(view,&entry)==ERROR_SUCCESS) {
        wchar_t names[512]{};
        DWORD length=std::size(names);
        const auto size=MsiRecordGetInteger(entry,2);
        if (size>0 && MsiRecordGetStringW(entry,1,names,&length)==ERROR_SUCCESS) {
            const auto separator=std::wcschr(names,L'|');
            const auto name=separator?separator+1:names;
            const auto suffix=std::wcsrchr(name,L'.');
            if (suffix && !_wcsicmp(suffix,L".exe")) {
                std::printf("%s{\"name\":",first?"":",");
                jsonText(name);
                std::printf(",\"size\":%d,\"priority\":%d}",size,priority);
                first=false;
            }
        }
        MsiCloseHandle(entry);
    }
    MsiViewClose(view);
}

int msiDesktopEntries(const wchar_t *path)
{
    MSIHANDLE db=0,shortcuts=0,files=0,components=0;
    if (MsiOpenDatabaseW(path,MSIDBOPEN_READONLY,&db)!=ERROR_SUCCESS)
        return 2;
    std::printf("{\"entries\":[");
    bool first=true;
    MsiDatabaseOpenViewW(db,L"SELECT `FileName`, `FileSize` FROM `File` WHERE `File` = ?",&files);
    MsiDatabaseOpenViewW(db,L"SELECT `KeyPath` FROM `Component` WHERE `Component` = ?",&components);
    const auto directories=installerDirectories(db);
    if (MsiDatabaseOpenViewW(db,L"SELECT `Target`, `Arguments`, `Component_`, `Directory_` FROM `Shortcut`",&shortcuts)==ERROR_SUCCESS
            && MsiViewExecute(shortcuts,0)==ERROR_SUCCESS) {
        for (unsigned n=0;n<256;++n) {
            MSIHANDLE row=0;
            if (MsiViewFetch(shortcuts,&row)!=ERROR_SUCCESS)
                break;
            wchar_t target[160]{};
            DWORD length=std::size(target);
            const int priority=shortcutPriority(recordText(row,4),directories);
            if (priority>0 && MsiRecordDataSize(row,2)==0 && MsiRecordGetStringW(row,1,target,&length)==ERROR_SUCCESS && length) {
                const bool direct=length>3 && target[0]==L'[' && target[1]==L'#' && target[length-1]==L']';
                if (direct)
                    target[length-1]=0;
                MSIHANDLE params=MsiCreateRecord(1);
                if (MsiRecordSetStringW(params,1,direct?target+2:target)==ERROR_SUCCESS) {
                    if (direct) {
                        printDesktopFile(files,params,first,priority);
                    } else {
                        wchar_t component[160]{};
                        length=std::size(component);
                        if (components && target[0]!=L'[' && MsiRecordGetStringW(row,3,component,&length)==ERROR_SUCCESS
                                && MsiRecordSetStringW(params,1,component)==ERROR_SUCCESS && MsiViewExecute(components,params)==ERROR_SUCCESS) {
                            MSIHANDLE key=0;
                            if (MsiViewFetch(components,&key)==ERROR_SUCCESS) {
                                printDesktopFile(files,key,first,priority);
                                MsiCloseHandle(key);
                            }
                            MsiViewClose(components);
                        }
                    }
                }
                MsiCloseHandle(params);
            }
            MsiCloseHandle(row);
        }
    }
    if (components) MsiCloseHandle(components);
    if (files) MsiCloseHandle(files);
    if (shortcuts) MsiCloseHandle(shortcuts);
    MsiCloseHandle(db);
    std::puts("]}");
    return 0;
}

int msiLaunchConditions(const wchar_t *file)
{
    MSIHANDLE database=0, view=0;
    if (MsiOpenDatabaseW(file,MSIDBOPEN_READONLY,&database)!=ERROR_SUCCESS)
        return 2;
    const bool opened=MsiDatabaseOpenViewW(database,L"SELECT `Condition` FROM `LaunchCondition`",&view)==ERROR_SUCCESS;
    if (!opened || MsiViewExecute(view,0)!=ERROR_SUCCESS) {
        if (opened)
            MsiCloseHandle(view);
        MsiCloseHandle(database);
        return 2;
    }
    std::printf("{\"conditions\":[");
    bool first=true;
    for (unsigned index=0;index<64;++index) {
        MSIHANDLE record=0;
        if (MsiViewFetch(view,&record)!=ERROR_SUCCESS)
            break;
        wchar_t condition[512]{};
        DWORD length=512;
        if (MsiRecordGetStringW(record,1,condition,&length)==ERROR_SUCCESS && length) {
            if (!first)
                std::putchar(',');
            jsonText(condition);
            first=false;
        }
        MsiCloseHandle(record);
    }
    std::puts("]}");
    MsiCloseHandle(view);
    MsiCloseHandle(database);
    return 0;
}

// An installed MSI component can have a product registration and files without providing an application to launch.
std::wstring recordText(MSIHANDLE record,unsigned field)
{
    wchar_t buffer[4096]{};
    DWORD size=std::size(buffer);
    if (MsiRecordGetStringW(record,field,buffer,&size)!=ERROR_SUCCESS)
        return {};
    return std::wstring(buffer,size);
}

int installedMsiComponent(const wchar_t *source)
{
    MSIHANDLE raw=0;
    if (MsiOpenDatabaseW(source,MSIDBOPEN_READONLY,&raw)!=ERROR_SUCCESS)
        return 1;
    PMSIHANDLE database=raw;
    const auto rows=[&](const wchar_t *sql,const auto &take) {
        MSIHANDLE rawView=0;
        if (MsiDatabaseOpenViewW(database,sql,&rawView)!=ERROR_SUCCESS)
            return false;
        PMSIHANDLE view=rawView;
        if (MsiViewExecute(view,0)!=ERROR_SUCCESS)
            return false;
        for (unsigned i=0;i<25000;++i) {
            MSIHANDLE rawRow=0;
            const auto status=MsiViewFetch(view,&rawRow);
            if (status==ERROR_NO_MORE_ITEMS)
                return true;
            if (status!=ERROR_SUCCESS)
                return false;
            PMSIHANDLE row=rawRow;
            if (!take(row))
                return false;
        }
        return false;
    };
    std::wstring product,name;
    if (!rows(L"SELECT `Property`,`Value` FROM `Property`", [&](MSIHANDLE row) {
        const auto key=recordText(row,1);
        if (key==L"ProductCode") product=recordText(row,2);
        if (key==L"ProductName") name=recordText(row,2);
        return true;
    }) || product.size()!=38 || name.empty() || MsiQueryProductStateW(product.c_str())!=INSTALLSTATE_DEFAULT)
        return 1;
    wchar_t installedName[1024]{};
    DWORD size=std::size(installedName);
    if (MsiGetProductInfoW(product.c_str(),INSTALLPROPERTY_INSTALLEDPRODUCTNAME,installedName,&size)!=ERROR_SUCCESS
            || _wcsicmp(name.c_str(),installedName)!=0)
        return 1;
    // Optional features may declare a shortcut even when the feature was not installed.
    if (MsiDatabaseIsTablePersistentW(database,L"Shortcut")==MSICONDITION_TRUE
            && !rows(L"SELECT `Component`.`ComponentId` FROM `Shortcut`,`Component` "
                     L"WHERE `Shortcut`.`Component_`=`Component`.`Component`",[&](MSIHANDLE row) {
        const auto guid=recordText(row,1);
        wchar_t path[4096]{};
        DWORD length=std::size(path);
        if (guid.empty())
            return false;
        const auto state=MsiGetComponentPathW(product.c_str(),guid.c_str(),path,&length);
        return state==INSTALLSTATE_ABSENT || state==INSTALLSTATE_UNKNOWN;
    }))
        return 1;
    std::set<std::wstring> files;
    const auto sql=L"SELECT `File`.`File`,`File`.`FileName`,`File`.`FileSize`,`Component`.`ComponentId`,"
                   L"`Component`.`KeyPath` FROM `File`,`Component` WHERE `File`.`Component_`=`Component`.`Component`";
    if (!rows(sql,[&](MSIHANDLE row) {
        const auto guid=recordText(row,4);
        if (guid.empty())
            return true;
        wchar_t path[4096]{};
        DWORD length=std::size(path);
        if (MsiGetComponentPathW(product.c_str(),guid.c_str(),path,&length)!=INSTALLSTATE_LOCAL)
            return true;
        auto filename=recordText(row,2);
        const auto bar=filename.find(L'|');
        if (bar!=filename.npos) filename.erase(0,bar+1);
        const auto dot=filename.rfind(L'.');
        const auto extension=dot==filename.npos?L"":filename.c_str()+dot;
        for (const auto *runnable : {L".exe",L".com",L".bat",L".cmd",L".lnk"})
            if (!_wcsicmp(extension,runnable))
                return false;
        if (recordText(row,1)!=recordText(row,5) || length<4 || _wcsnicmp(path,L"C:\\",3)!=0)
            return true;
        const auto leaf=std::wcsrchr(path,L'\\');
        WIN32_FILE_ATTRIBUTE_DATA data{};
        const int expected=MsiRecordGetInteger(row,3);
        if (leaf && !_wcsicmp(leaf+1,filename.c_str()) && expected>0 && GetFileAttributesExW(path,GetFileExInfoStandard,&data)
                && !(data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
                && !data.nFileSizeHigh && data.nFileSizeLow==static_cast<DWORD>(expected))
            files.insert(path);
        return true;
    }) || files.empty())
        return 1;
    std::printf("{\"mode\":\"component_registry\",\"product_code\":");
    jsonText(product);
    std::printf(",\"product_name\":");
    jsonText(name);
    std::printf(",\"installed_files\":[");
    unsigned count=0;
    for (const auto &path : files) {
        if (count>=12) break;
        if (count++) std::putchar(',');
        jsonText(path);
    }
    std::puts("]}");
    return 0;
}

}

int wmain(int argc,wchar_t **argv)
{
    if (argc==3 && std::wcscmp(argv[1],L"--installed-msi-product")==0) {
        wchar_t package[4096]{};
        DWORD length=std::size(package);
        if (MsiGetProductInfoW(argv[2],INSTALLPROPERTY_LOCALPACKAGE,package,&length)!=ERROR_SUCCESS)
            return 1;
        return installedMsiComponent(package);
    }
    if (argc==3 && std::wcscmp(argv[1],L"--installed-msi-component")==0)
        return installedMsiComponent(argv[2]);
    if (argc>=3 && argc<=18 && std::wcscmp(argv[1],L"--desktop-links")==0)
        return desktopLinks(argc,argv);
    if (argc>=3 && std::wcscmp(argv[1],L"--run-msi")==0)
        return runSetup(argc,argv,true);
    if (argc>=3 && std::wcscmp(argv[1],L"--run-exe")==0)
        return runSetup(argc,argv,false);
    if (argc==3 && std::wcscmp(argv[1],L"--msi-desktop-entries")==0)
        return msiDesktopEntries(argv[2]);
    if (argc==3 && std::wcscmp(argv[1],L"--msi-summary")==0)
        return msiSummary(argv[2]);
    if (argc==3 && std::wcscmp(argv[1],L"--msi-launch-conditions")==0)
        return msiLaunchConditions(argv[2]);
    if ((argc==3 || argc==4) && std::wcscmp(argv[1],L"--drive-wizard")==0) {
        if (argc==4 && std::wcscmp(argv[3],L"--msi")!=0)
            return 2;
        return driveInstaller(argv[2],argc==4);
    }
    if (argc==3 && (!std::wcscmp(argv[2],L"--background") || !std::wcscmp(argv[2],L"--launch-background"))) {
        const bool run=activeBackgroundEntry(argv[1]);
        ServiceAttempt attempt;
        const auto service=run?std::wstring{}:runningOwnService(argv[1],!std::wcscmp(argv[2],L"--launch-background"),attempt);
        std::printf("{\"registered_process\":%s,\"registration\":",run || !service.empty()?"true":"false");
        jsonText(run?L"run":service.empty()?L"":L"service");
        std::printf(",\"service\":");
        jsonText(service.empty()?attempt.name:service);
        if (!run && service.empty() && !attempt.name.empty())
            std::printf(",\"reason\":\"service_not_running\",\"service_state\":%lu,\"service_exit\":%lu",attempt.state,attempt.exitCode);
        std::puts("}");
        return 0;
    }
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
