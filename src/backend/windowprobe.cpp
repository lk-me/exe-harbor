#include <windows.h>
#include <dlgs.h>
#include "vfwprobe.h"
#include "shellprobe.h"
#include "vulkanprobe.h"
#include <msiquery.h>
#include <shellapi.h>
#include <propidl.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <uiautomationclient.h>
#include <oleauto.h>

#include <algorithm>
#include <array>
#include <msidefs.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <initializer_list>
#include <iterator>
#include <map>
#include <set>
#include <regex>
#include <string>
#include <vector>

namespace {

struct Controls {
    bool settings=false;
    std::wstring requiredExecutable;
    std::wstring requiredFramework;
    bool missingRuntime=false;
    bool missingWebView=false;
    bool account = false;
    bool password = false;
    bool server = false;
    bool login = false;
    bool accessible = false;
    bool installButton = false;
    bool startupInputNotice = false;
    bool inspectSetupName = false;
    std::vector<HWND> setupNameLabels;
    std::vector<HWND> setupNameEdits;
    std::vector<HWND> setupNameButtons;
    bool signWithCertificate = false;
    bool verifySignature = false;
    std::vector<HWND> signInButtons;
    std::vector<HWND> passwordEdits;
    bool accountCaption = false;
    bool endpointCaption = false;
    HWND createVault = nullptr;
    HWND newPasswordEdit = nullptr;
    HWND confirmPasswordEdit = nullptr;
    bool editorReady = false;
    HWND previousLabel = nullptr;
    unsigned edits = 0;
    std::vector<HWND> plainEdits;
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

std::wstring normalizedCaption(std::wstring text)
{
    auto label=buttonLabel(std::move(text));
    while (!label.empty() && (std::iswspace(label.back()) || label.back()==L':' || label.back()==L'：')) label.pop_back();
    return label;
}

bool leftAlignedCaption(HWND label,HWND edit)
{
    RECT l{},e{};
    return label && GetWindowRect(label,&l) && GetWindowRect(edit,&e) && GetParent(label)==GetParent(edit)
        && e.left>=l.right && e.left-l.right<=24 && std::abs((e.top+e.bottom)-(l.top+l.bottom))<=12;
}

void inspectSetupNameControl(Controls &controls,HWND window,const wchar_t *windowClass)
{
    static const std::wregex prompt(
        LR"(^\s*(?:please\s+)?(?:enter|type|provide|choose|set)\s+(?:the\s+)?(?:name|label)\s+of\s+(?:your|the)\s+[a-z][a-z -]{0,26}\s*[:.]?\s*$)",
        std::regex_constants::icase);
    const std::wstring name=windowClass;
    const auto isClass=[&](const wchar_t *native,const wchar_t *winForms) {
        return !_wcsicmp(name.c_str(),native) || !_wcsnicmp(name.c_str(),winForms,std::wcslen(winForms));
    };
    if (isClass(L"Static",L"WindowsForms10.STATIC.") && controls.setupNameLabels.size()<2
            && std::regex_match(labelText(window),prompt))
        controls.setupNameLabels.push_back(window);
    if (isClass(L"Edit",L"WindowsForms10.EDIT.") && controls.setupNameEdits.size()<2)
        controls.setupNameEdits.push_back(window);
    if (isClass(L"Button",L"WindowsForms10.BUTTON.") && controls.setupNameButtons.size()<2) {
        const auto caption=buttonLabel(labelText(window));
        if (caption==L"ok" || caption==L"continue" || caption==L"save" || caption==L"create" || caption==L"submit")
            controls.setupNameButtons.push_back(window);
    }
}

bool setupNameForm(const Controls &controls)
{
    if (!controls.inspectSetupName || controls.login || controls.password || controls.account || controls.server
            || controls.setupNameLabels.size()!=1 || controls.setupNameEdits.size()!=1 || controls.setupNameButtons.size()!=1)
        return false;
    const auto edit=controls.setupNameEdits.front();
    if (GetWindowLongPtrW(edit,GWL_STYLE)&(ES_PASSWORD|ES_READONLY|ES_MULTILINE))
        return false;
    const auto parent=GetParent(controls.setupNameLabels.front());
    return parent && parent==GetParent(edit) && parent==GetParent(controls.setupNameButtons.front());
}

BOOL CALLBACK nativeControl(HWND window, LPARAM argument)
{
    auto &controls=*reinterpret_cast<Controls *>(argument);
    if (!IsWindowVisible(window) || controls.edits>=64)
        return TRUE;
    wchar_t name[64]{};
    GetClassNameW(window,name,64);
    const bool button=!_wcsicmp(name,L"Button");
    const bool commandButton=button || !_wcsicmp(name,L"ThunderRT6CommandButton");
    const auto caption=commandButton?buttonLabel(labelText(window)):std::wstring{};
    controls.signWithCertificate|=caption==L"sign with digital signature";
    controls.verifySignature|=caption==L"verify signature" || caption==L"verify digital signature";
    if (commandButton && controls.signInButtons.size()<8
            && (caption==L"sign in" || caption==L"log in" || caption==L"login" || caption==L"登录" || caption==L"登陆"))
        controls.signInButtons.push_back(window);
    if (button && (caption==L"create vault" || caption==L"criar cofre" || caption==L"创建密码库"))
        controls.createVault=window;
    if (!IsWindowEnabled(window)) return TRUE;
    if (controls.inspectSetupName) inspectSetupNameControl(controls,window,name);
    if (controls.settings && controls.requiredExecutable.empty() && !contains(name,{L"edit",L"textbox"})) {
        static const std::wregex required(LR"(^\s*([a-zA-Z0-9_.+-]{1,70}\.exe)\s+(?:location|path)\s*\(required\)\s*$)",std::regex_constants::icase);
        const auto label=labelText(window);
        std::wsmatch match;
        if (std::regex_match(label,match,required))
            controls.requiredExecutable=match[1];
    }
    if (!_wcsicmp(name,L"Static") || !_wcsicmp(name,L"SysLink")) {
        const auto label=labelText(window);
        controls.missingWebView |= contains(label,{L"could not find the webview2 runtime",L"找不到 webview2 运行时"});
    }
    if (!_wcsicmp(name,L"Static")) {
        controls.previousLabel=window;
        const auto label=labelText(window);
        controls.login |= loginLabel(label);
        static const std::wregex startupInput(
            LR"(\byou will (?:then )?be (?:asked|prompted|required) to (?:enter|type|provide|choose|select|create|set)\s+)",
            std::regex_constants::icase);
        controls.startupInputNotice |= std::regex_search(label,startupInput);
        controls.missingRuntime |= contains(label,{L"you must install .net to run this application",
            L"you must install or update .net to run this application"});
        static const std::wregex framework(
            LR"(^\s*(?:warning:\s*)?you appear to be missing the \.net framework (4\.[0-8](?:\.[0-9])?) or (?:higher|later)\b)",
            std::regex_constants::icase);
        std::wsmatch match;
        if (std::regex_search(label,match,framework)) controls.requiredFramework=match[1].str();
    } else if (button) {
        controls.login |= loginLabel(caption);
        controls.installButton |= caption==L"install" || caption==L"安装";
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
            const auto normalized=normalizedCaption(label);
            if (style&ES_PASSWORD) {
                if (normalized==L"new password" || normalized==L"senha nova" || normalized==L"新密码")
                    controls.newPasswordEdit=window;
                if (normalized==L"confirm password" || normalized==L"confirme a senha" || normalized==L"确认密码")
                    controls.confirmPasswordEdit=window;
            } else if ((normalized==L"manager ip" || normalized==L"management server ip" || normalized==L"remote host")
                       && leftAlignedCaption(controls.previousLabel,window)) {
                controls.server=controls.endpointCaption=true;
            }
            if (style&ES_PASSWORD) {
                if (controls.passwordEdits.size()<8) controls.passwordEdits.push_back(window);
            } else if (controls.plainEdits.size()<8) controls.plainEdits.push_back(window);
            controls.accessible=true;
        }
        controls.previousLabel=nullptr;
    }
    return TRUE;
}

// The editable portion of a combo box is a child. Its caption belongs to the outer field.
HWND upperFieldCaption(HWND edit)
{
    auto anchor=edit;
    auto parent=GetParent(edit);
    wchar_t cls[80]{};
    GetClassNameW(parent,cls,80);
    if (!_wcsicmp(cls,L"ComboBox")) {
        if (FindWindowExW(parent,nullptr,L"Edit",nullptr)!=edit
                || FindWindowExW(parent,edit,L"Edit",nullptr)) return nullptr;
        anchor=parent;
        parent=GetParent(anchor);
    }
    RECT field{};
    if (!GetWindowRect(anchor,&field)) return nullptr;
    HWND candidate=nullptr;
    unsigned count=0;
    for (auto label=GetWindow(parent,GW_CHILD);label && count++<128;label=GetWindow(label,GW_HWNDNEXT)) {
        RECT r{};
        if (!IsWindowVisible(label) || GetWindow(label,GW_CHILD) || !GetWindowRect(label,&r)) continue;
        const auto gap=field.top-r.bottom, width=r.right-r.left, height=r.bottom-r.top;
        if (gap<0 || gap>6 || std::abs(r.left-field.left)>5 || width<8 || width>224 || height<8 || height>30) continue;
        GetClassNameW(label,cls,80);
        const size_t length=std::wcslen(cls);
        if (_wcsicmp(cls,L"Static") && (length<10 || _wcsicmp(cls+length-10,L"StaticText"))) continue;
        if (GetWindowLongPtrW(label,GWL_STYLE)&WS_TABSTOP) continue;
        if (candidate) return nullptr;
        candidate=label;
    }
    return candidate;
}

bool hasUpperAccountCaption(const Controls &controls)
{
    if (controls.signInButtons.empty() || controls.passwordEdits.size()!=1 || controls.plainEdits.size()!=1) return false;
    const auto caption=upperFieldCaption(controls.plainEdits.front());
    if (!caption || GetParent(controls.passwordEdits.front())!=GetParent(caption)) return false;
    const auto sameForm=[caption](HWND button){return GetParent(button)==GetParent(caption);};
    if (std::none_of(controls.signInButtons.begin(),controls.signInButtons.end(),sameForm)) return false;
    auto label=buttonLabel(labelText(caption));
    while (!label.empty() && (iswspace(label.back()) || label.back()==L':' || label.back()==L'：')) label.pop_back();
    static const std::set<std::wstring> accounts{L"user",L"username",L"user name",L"account",L"account name",
        L"email",L"email address",L"e-mail",L"e-mail address",L"账号",L"帐号",L"账户",L"用户名",L"邮箱",L"电子邮件"};
    return accounts.count(label)!=0;
}

// Custom-drawn captions can be separate sibling windows. Never capture an edit control.
HWND adjacentCaption(HWND edit)
{
    RECT field{};
    if (!GetWindowRect(edit,&field)) return nullptr;
    HWND nearest=nullptr;
    LONG best=14;
    unsigned scanned=0;
    for (auto label=GetWindow(GetParent(edit),GW_CHILD);label && scanned++<128;label=GetWindow(label,GW_HWNDNEXT)) {
        RECT r{};
        if (label==edit || !IsWindowVisible(label) || GetWindow(label,GW_CHILD) || !GetWindowRect(label,&r)) continue;
        const auto gap=field.left-r.right, width=r.right-r.left, height=r.bottom-r.top;
        if (gap<0 || gap>=best || width<8 || width>180 || height<8 || height>30
                || std::abs((r.top+r.bottom)-(field.top+field.bottom))>height/2) continue;
        wchar_t cls[80]{};
        GetClassNameW(label,cls,80);
        if (contains(cls,{L"edit",L"combo",L"button",L"list",L"password"}) || (GetWindowLongPtrW(label,GWL_STYLE)&WS_TABSTOP))
            continue;
        const POINT center{(r.left+r.right)/2,(r.top+r.bottom)/2};
        if (WindowFromPoint(center)!=label) continue;
        nearest=label;best=gap;
    }
    return nearest;
}

// Owner-drawn captions have no HWND of their own. Only sample exposed client
// pixels beside an enabled non-password edit on a connection form.
bool paintedCaptionRect(HWND edit,RECT &row)
{
    const HWND parent=GetParent(edit);
    RECT r{},client{};
    if (!parent || !GetClientRect(parent,&client) || !GetWindowRect(edit,&r)) return false;
    MapWindowPoints(nullptr,parent,reinterpret_cast<POINT *>(&r),2);
    row={std::max(0L,r.left-180),r.top,r.left-2,r.bottom};
    if (row.right-row.left<32 || row.bottom-row.top<8 || row.bottom-row.top>30
            || row.top<0 || row.bottom>client.bottom || row.right>client.right) return false;
    RECT screen=row;
    MapWindowPoints(parent,nullptr,reinterpret_cast<POINT *>(&screen),2);
    unsigned scanned=0;
    for (auto child=GetWindow(parent,GW_CHILD);child;child=GetWindow(child,GW_HWNDNEXT)) {
        if (++scanned>128) return false;
        RECT other{},overlap{};
        if (IsWindowVisible(child) && GetWindowRect(child,&other) && IntersectRect(&overlap,&screen,&other))
            return false;
    }
    for (LONG x : {screen.left,screen.right-1})
        for (LONG y : {screen.top,screen.bottom-1})
            if (WindowFromPoint({x,y})!=parent) return false;
    return true;
}

void printCaptionPixels(const Controls &controls,bool paintedEndpoint=false)
{
    std::printf(paintedEndpoint?",\"endpoint_caption_strips\":[":",\"caption_strips\":[");
    bool first=true;
    for (const auto edit : controls.plainEdits) {
        const auto label=paintedEndpoint?GetParent(edit):adjacentCaption(edit);
        RECT r{};
        if (!label || (paintedEndpoint?!paintedCaptionRect(edit,r):!GetClientRect(label,&r))) continue;
        const auto x=r.left,y=r.top;
        OffsetRect(&r,-x,-y);
        if (r.right<8 || r.bottom<8 || r.right>180 || r.bottom>30) continue;
        HDC dc=GetDC(label);
        if (!dc) continue;
        BITMAPINFO info{};
        info.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth=r.right;
        info.bmiHeader.biHeight=-r.bottom;
        info.bmiHeader.biPlanes=1;
        info.bmiHeader.biBitCount=32;
        void *data=nullptr;
        HDC memory=CreateCompatibleDC(dc);
        HBITMAP bitmap=CreateDIBSection(dc,&info,DIB_RGB_COLORS,&data,nullptr,0);
        if (memory && bitmap) {
            const auto old=SelectObject(memory,bitmap);
            if (BitBlt(memory,0,0,r.right,r.bottom,dc,x,y,SRCCOPY)) {
                GdiFlush();
                std::printf("%s{\"w\":%ld,\"h\":%ld,\"gray\":\"",first?"":",",r.right,r.bottom);
                static const char digits[]="0123456789abcdef";
                const auto *pixels=static_cast<const BYTE *>(data);
                std::string gray;
                gray.reserve(r.right*r.bottom*2);
                for (LONG i=0;i<r.right*r.bottom;++i) {
                    const auto v=(pixels[4*i]*29+pixels[4*i+1]*150+pixels[4*i+2]*77)>>8;
                    gray+=digits[v>>4];gray+=digits[v&15];
                }
                std::printf("%s\"}",gray.c_str());
                first=false;
            }
            SelectObject(memory,old);
        }
        if (bitmap) DeleteObject(bitmap);
        if (memory) DeleteDC(memory);
        ReleaseDC(label,dc);
    }
    std::putchar(']');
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
    const int needed=WideCharToMultiByte(CP_UTF8,0,value.c_str(),-1,nullptr,0,nullptr,nullptr);
    std::string data(needed>0?needed:0,'\0');
    const int count=needed>0?WideCharToMultiByte(CP_UTF8,0,value.c_str(),-1,data.data(),needed,nullptr,nullptr):0;
    std::putchar('"');
    for (int i=0;i+1<count;++i) {
        const auto byte=static_cast<unsigned char>(data[i]);
        if (byte<32) {
            std::printf("\\u%04x",unsigned(byte));
        } else {
            if (byte=='"' || byte=='\\') std::putchar('\\');
            std::putchar(byte);
        }
    }
    std::putchar('"');
}

struct Search {
    const wchar_t *entry;
    IUIAutomation *automation;
    unsigned windows = 0;
    DWORD requiredPid = 0;
};

enum class ClientRender { Unknown, White, Uniform, Painted };

ClientRender clientRender(HWND window,bool compact)
{
    RECT area{};
    POINT origin{};
    if (!GetClientRect(window,&area) || (compact ? area.right<64 || area.bottom<20 : area.right<240 || area.bottom<150)
            || !ClientToScreen(window,&origin))
        return ClientRender::Unknown;
    HDC screen=GetDC(nullptr);
    if (!screen)
        return ClientRender::Unknown;
    constexpr int columns=19, rows=13;
    unsigned sampled=0, white=0, similar=0, contrast=0;
    COLORREF first=CLR_INVALID;
    for (int row=1;row<=rows;++row) {
        for (int col=1;col<=columns;++col) {
            const POINT at{origin.x+area.right*col/(columns+1),origin.y+area.bottom*row/(rows+1)};
            if (GetAncestor(WindowFromPoint(at),GA_ROOT)!=window)
                continue;
            const auto color=GetPixel(screen,at.x,at.y);
            if (color==CLR_INVALID)
                continue;
            ++sampled;
            if (GetRValue(color)>=247 && GetGValue(color)>=247 && GetBValue(color)>=247)
                ++white;
            if (first==CLR_INVALID) first=color;
            const auto delta=std::max({std::abs(GetRValue(color)-GetRValue(first)),
                                       std::abs(GetGValue(color)-GetGValue(first)),
                                       std::abs(GetBValue(color)-GetBValue(first))});
            if (delta<=16) ++similar;
            if (delta>=64) ++contrast;
        }
    }
    ReleaseDC(nullptr,screen);
    if (sampled*100<columns*rows*78) return ClientRender::Unknown;
    if (white*100>=sampled*98) return ClientRender::White;
    return similar>=4 && contrast>=4 ? ClientRender::Painted : ClientRender::Uniform;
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

void controlPanelCommands()
{
    std::set<std::wstring> commands;
    for (const auto hive : {HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE}) {
        for (const auto view : {KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
            HKEY panels=nullptr;
            if (RegOpenKeyExW(hive,L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ControlPanel\\NameSpace",
                              0,KEY_ENUMERATE_SUB_KEYS|view,&panels)!=ERROR_SUCCESS)
                continue;
            const auto valueView=view==KEY_WOW64_32KEY?RRF_SUBKEY_WOW6432KEY:RRF_SUBKEY_WOW6464KEY;
            for (DWORD index=0;index<128;++index) {
                wchar_t child[256]{};
                DWORD length=std::size(child);
                if (RegEnumKeyExW(panels,index,child,&length,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS)
                    break;
                CLSID classId{};
                if (length!=38 || child[0]!=L'{' || CLSIDFromString(child,&classId)!=S_OK)
                    continue;
                const auto key=std::wstring(L"Software\\Classes\\CLSID\\")+child+L"\\Shell\\Open\\Command";
                wchar_t command[1025]{};
                DWORD size=sizeof(command)-sizeof(wchar_t);
                if (RegGetValueW(hive,key.c_str(),nullptr,RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ|RRF_NOEXPAND|valueView,
                                 nullptr,command,&size)==ERROR_SUCCESS && *command)
                    commands.emplace(command);
            }
            RegCloseKey(panels);
        }
    }
    std::putchar('[');
    bool first=true;
    for (const auto &command : commands) {
        if (!first)
            std::putchar(',');
        first=false;
        jsonText(command);
    }
    std::puts("]");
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

struct TraySearch {
    const wchar_t *entry;
    unsigned candidates=0;
    int icon=-1;
};

BOOL CALLBACK findRegisteredIcon(HWND window,LPARAM param)
{
    auto &search=*reinterpret_cast<TraySearch *>(param);
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    if (!pid || !stableEntryProcess(search.entry,pid))
        return TRUE;
    if (++search.candidates>48)
        return FALSE;
    NOTIFYICONDATAW data{};
    data.cbSize=sizeof(data);
    data.hWnd=window;
    // No flags: leave all icon fields intact. Wine's shell acknowledges this request only
    // for an existing (owner HWND, icon ID) registration. Never create a test icon.
    for (UINT id=0;id<16;++id) {
        data.uID=id;
        if (Shell_NotifyIconW(NIM_MODIFY,&data)) {
            search.icon=static_cast<int>(id);
            return FALSE;
        }
    }
    return TRUE;
}

int registeredTrayIcon(const wchar_t *entry)
{
    TraySearch search{entry};
    EnumWindows(findRegisteredIcon,reinterpret_cast<LPARAM>(&search));
    HWND window=nullptr;
    for (unsigned n=0;search.icon<0 && search.candidates<48 && n<256;++n) {
        window=FindWindowExW(HWND_MESSAGE,window,nullptr,nullptr);
        if (!window || !findRegisteredIcon(window,reinterpret_cast<LPARAM>(&search)))
            break;
    }
    return search.icon;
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
        SERVICE_STATUS_PROCESS status{};
        if (QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE *>(&status),sizeof(status),&needed))
            attempt.exitCode=status.dwWin32ExitCode;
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

DWORD uniqueJavaProcess(const wchar_t *target)
{
    const auto leaf=std::wcsrchr(target,L'\\');
    if (!leaf || _wcsicmp(leaf+1,L"javaw.exe")) return 0;
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (snapshot==INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W item{};
    item.dwSize=sizeof(item);
    DWORD matched=0;
    for (BOOL more=Process32FirstW(snapshot,&item);more;more=Process32NextW(snapshot,&item)) {
        if (_wcsicmp(item.szExeFile,leaf+1)) continue;
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,item.th32ProcessID);
        wchar_t path[32768]{};
        DWORD length=std::size(path);
        const bool readable=process && QueryFullProcessImageNameW(process,0,path,&length);
        if (process) CloseHandle(process);
        if (!readable) { matched=0; break; }
        if (!_wcsicmp(path,target)) {
            if (matched) { matched=0; break; }
            matched=item.th32ProcessID;
        }
    }
    CloseHandle(snapshot);
    return matched;
}

bool focusedTkTextSurface(HWND window,DWORD thread)
{
    GUITHREADINFO ui{sizeof(ui)};
    if (!GetGUIThreadInfo(thread,&ui) || ui.hwndActive!=window || !ui.hwndFocus
            || ui.hwndCaret!=ui.hwndFocus || (ui.flags&(GUI_INMENUMODE|GUI_INMOVESIZE))
            || !IsChild(window,ui.hwndFocus) || !IsWindowVisible(ui.hwndFocus) || !IsWindowEnabled(ui.hwndFocus)
            || GetWindowThreadProcessId(ui.hwndFocus,nullptr)!=thread) return false;
    wchar_t kind[32]{};
    RECT area{};
    const auto caret=ui.rcCaret;
    // Tk also creates an origin caret on generic focus changes. Require a placed caret
    // inside a substantial, responsive text surface; leave the document untouched.
    if (!GetClassNameW(ui.hwndFocus,kind,std::size(kind)) || _wcsicmp(kind,L"TkChild")
            || !GetClientRect(ui.hwndFocus,&area) || area.right<120 || area.bottom<40
            || (caret.left==0 && caret.top==0) || caret.left<0 || caret.top<0
            || caret.right<=caret.left || caret.bottom<=caret.top
            || caret.right>area.right || caret.bottom>area.bottom) return false;
    DWORD_PTR reply=0;
    return SendMessageTimeoutW(ui.hwndFocus,WM_NULL,0,0,SMTO_ABORTIFHUNG|SMTO_ERRORONEXIT,150,&reply)!=0;
}

BOOL CALLBACK inspectWindow(HWND window, LPARAM argument)
{
    auto &search=*reinterpret_cast<Search *>(argument);
    RECT rect{};
    if (!IsWindowVisible(window) || IsIconic(window) || !GetWindowRect(window,&rect)
            || rect.right-rect.left<64 || rect.bottom-rect.top<20)
        return TRUE;
    DWORD pid=0;
    const auto thread=GetWindowThreadProcessId(window,&pid);
    if (search.requiredPid && pid!=search.requiredPid) return TRUE;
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
    const bool compact=rect.bottom-rect.top<40;
    if (compact && (title.empty() || GetWindow(window,GW_OWNER)))
        return TRUE;
    const auto render=clientRender(window,compact);
    if (compact && render!=ClientRender::Painted)
        return TRUE;
    const auto style=GetWindowLongPtrW(window,GWL_STYLE);
    const bool fixedDialog=!(style&WS_MAXIMIZEBOX) && !GetMenu(window) && rect.right-rect.left<=640 && rect.bottom-rect.top<=500;
    static const std::wregex nameDialog(
        LR"(^(?:set|create|choose|enter)\s+(?:(?:a|the|your)\s+)?(?:[a-z][a-z -]{0,25}\s+)?(?:name|label)$)",
        std::regex_constants::icase);
    Controls controls;
    controls.inspectSetupName=!GetMenu(window) && std::regex_match(title,nameDialog);
    controls.settings=contains(title,{L"options",L"preferences",L"settings",L"设置"});
    controls.login=loginLabel(title);
    EnumChildWindows(window,nativeControl,reinterpret_cast<LPARAM>(&controls));
    inspectAccessible(search.automation,window,controls);
    controls.accountCaption=hasUpperAccountCaption(controls);
    controls.account|=controls.accountCaption;
    wchar_t windowClass[64]{};
    GetClassNameW(window,windowClass,64);
    const bool frameworkWarning=!controls.requiredFramework.empty() && !controls.edits && !_wcsicmp(windowClass,L"#32770");
    const bool runtimeDialog=frameworkWarning || (controls.missingRuntime && !_wcsicmp(windowClass,L"#32770"));
    const bool missingWebView=controls.missingWebView && !_wcsicmp(windowClass,L"#32770");
    const bool namedError=title.size()>6 && !_wcsicmp(title.c_str()+title.size()-6,L" Error");
    const bool error=runtimeDialog || missingWebView || namedError || !_wcsicmp(title.c_str(),L"Error") || contains(title,{L"fatal error",L"application error",L"错误",L"安装失败"});
    const bool tkEditor=!controls.edits && !controls.editorReady && render==ClientRender::White
        && !_wcsicmp(windowClass,L"TkTopLevel") && focusedTkTextSurface(window,thread);
    const bool blank=!controls.edits && !controls.editorReady && !tkEditor && render==ClientRender::White;
    const bool loading=contains(title,{L"splash",L"loading",L"正在启动",L"加载中"});
    const bool setup=contains(title,{L"installation wizard",L"setup wizard",L"install wizard",L"安装向导"})
        || (controls.installButton && contains(L' '+title,{L" setup",L" installer",L"安装程序"}));
    if (search.windows++)
        std::putchar(',');
    std::printf("{\"observation_window\":\"%p\",\"title\":",static_cast<void *>(window));
    jsonText(title);
    if (controls.createVault && controls.newPasswordEdit && controls.confirmPasswordEdit
            && GetParent(controls.newPasswordEdit)==GetParent(controls.createVault)
            && GetParent(controls.confirmPasswordEdit)==GetParent(controls.createVault))
        std::printf(",\"vault_creation\":true");
    if (controls.endpointCaption) std::printf(",\"label_source\":\"adjacent_endpoint_caption\"");
    else if (controls.accountCaption) std::printf(",\"label_source\":\"upper_static_caption\"");
    if (compact) std::printf(",\"compact_render_verified\":true");
    if (tkEditor) std::printf(",\"editor_surface\":\"tk_caret\"");
    std::printf(",\"fixed_dialog\":%s",fixedDialog?"true":"false");
    if (fixedDialog && !_wcsicmp(windowClass,L"#32770") && controls.startupInputNotice)
        std::printf(",\"startup_input_notice\":true");
    if (setupNameForm(controls))
        std::printf(",\"startup_input_form\":true");
    if (!fixedDialog && controls.signWithCertificate && controls.verifySignature && controls.signInButtons.empty()
            && !loginLabel(title) && !controls.account && !controls.endpointCaption)
        std::printf(",\"credential_scope\":\"certificate\"");
    if (frameworkWarning) {
        std::printf(",\"required_framework\":");
        jsonText(controls.requiredFramework);
    }
    std::printf(",\"required_executable\":");
    jsonText(controls.requiredExecutable);
    std::printf(",\"editable\":%u,\"account\":%s,\"password\":%s,\"server\":%s,\"login_hint\":%s,"
                "\"accessible\":%s,\"error\":%s,\"missing_webview2\":%s,\"blank\":%s,\"loading\":%s,\"setup\":%s",controls.edits,controls.account?"true":"false",
                controls.password?"true":"false",controls.server?"true":"false",controls.login?"true":"false",
                controls.accessible?"true":"false",error?"true":"false",missingWebView?"true":"false",blank?"true":"false",loading?"true":"false",
                setup?"true":"false");
    if (controls.password && controls.edits>=2 && !controls.account && !controls.server && !setup && !error)
        printCaptionPixels(controls);
    if (!setup && !error && !controls.server && controls.login && !controls.plainEdits.empty()
            && contains(title,{L"new connection",L"connect to",L"连接到",L"新建连接"}))
        printCaptionPixels(controls,true);
    std::putchar('}');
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
    struct ScopeChoice { HWND window; bool currentUser; bool checked; };
    HWND button = nullptr;
    const char *action = nullptr;
    std::wstring contents;
    unsigned controls = 0;
    bool navigation = false;
    bool manual = false;
    HWND editable = nullptr;
    HWND agreement = nullptr;
    bool licenseConsent = false;
    bool hasAgreement = false;
    bool linkedLicenseConsent = false;
    bool menuFolderOption = false;
    HWND confirmDestination = nullptr;
    HWND closeCompleted = nullptr;
    bool ambiguousClose = false;
    std::vector<ScopeChoice> scopeChoices;
};

bool defaultCurrentUserScope(const WizardPage &page)
{
    if (page.scopeChoices.size()!=2 || page.editable || !page.button || !page.action
            || std::strcmp(page.action,"install")!=0
            || !contains(page.contents,{L"who should this application be installed for?"})) return false;
    const auto &a=page.scopeChoices[0], &b=page.scopeChoices[1];
    if (GetParent(a.window)!=GetParent(b.window) || a.currentUser==b.currentUser
            || a.checked==b.checked || !(a.currentUser?a.checked:b.checked)) return false;
    for (const auto &choice : page.scopeChoices) {
        DWORD_PTR state=0;
        if (!IsWindowVisible(choice.window) || !IsWindowEnabled(choice.window)
                || !SendMessageTimeoutW(choice.window,BM_GETCHECK,0,0,SMTO_ABORTIFHUNG,100,&state)
                || (state==BST_CHECKED)!=choice.checked || (state!=BST_CHECKED && state!=BST_UNCHECKED)) return false;
    }
    return true;
}

HWND defaultInstallerLanguage(HWND dialog)
{
    const auto title=buttonLabel(text(dialog));
    if (title!=L"installer language" && title!=L"select setup language")
        return nullptr;
    HWND selection=nullptr, confirm=nullptr, cancel=nullptr;
    bool prompt=false;
    unsigned controls=0;
    for (HWND child=GetWindow(dialog,GW_CHILD);child;child=GetWindow(child,GW_HWNDNEXT)) {
        if (++controls>16) return nullptr;
        if (!IsWindowVisible(child)) continue;
        wchar_t kind[32]{};
        GetClassNameW(child,kind,std::size(kind));
        const auto caption=buttonLabel(labelText(child));
        if (!_wcsicmp(kind,L"Static")) {
            if (caption.empty()) continue;
            if (prompt || (caption!=L"please select a language." && caption!=L"please select a language"
                    && caption!=L"please select the language of the installer"
                    && caption!=L"please select the language of the installer."
                    && caption!=L"select the language to use during the installation.")) return nullptr;
            prompt=true;
        } else if (!_wcsicmp(kind,L"ComboBox") && !selection && IsWindowEnabled(child)
                   && (GetWindowLongPtrW(child,GWL_STYLE)&3)==CBS_DROPDOWNLIST) {
            DWORD_PTR index=0;
            if (!SendMessageTimeoutW(child,CB_GETCURSEL,0,0,SMTO_ABORTIFHUNG,100,&index)
                    || index==static_cast<DWORD_PTR>(CB_ERR)) return nullptr;
            selection=child;
        } else if (!_wcsicmp(kind,L"Button") && IsWindowEnabled(child)) {
            const auto type=GetWindowLongPtrW(child,GWL_STYLE)&BS_TYPEMASK;
            if (type!=BS_PUSHBUTTON && type!=BS_DEFPUSHBUTTON) return nullptr;
            if (GetDlgCtrlID(child)==IDOK && !confirm && caption==L"ok") confirm=child;
            else if (GetDlgCtrlID(child)==IDCANCEL && !cancel && caption==L"cancel") cancel=child;
            else return nullptr;
        } else {
            return nullptr;
        }
    }
    return prompt && selection && cancel?confirm:nullptr;
}

bool defaultInstallDirectory(const WizardPage &page)
{
    if (!page.editable || !contains(page.contents,{L"destination folder",L"destination location",L"install location",
            L"installation folder",L"installation directory",L"where do you want to install",L"安装目录",L"安装位置",L"目标文件夹"}))
        return false;
    DWORD_PTR length=0;
    if (!SendMessageTimeoutW(page.editable,WM_GETTEXTLENGTH,0,0,SMTO_ABORTIFHUNG,100,&length) || !length || length>=160)
        return false;
    const auto path=labelText(page.editable);
    const std::wstring root=L"C:\\Program Files\\", x86=L"C:\\Program Files (x86)\\";
    if (path.size()!=length || path.size()<4 || _wcsnicmp(path.c_str(),L"C:\\",3) || path.back()==L'\\'
            || path.find(L"..")!=path.npos || path.find_first_of(L":/%*?\"<>|",2)!=path.npos) return false;
    if (!_wcsnicmp(path.c_str(),root.c_str(),root.size()) || !_wcsnicmp(path.c_str(),x86.c_str(),x86.size()))
        return true;
    // Some SDKs propose one new directory directly below C:. Never approve an existing root directory.
    const auto leaf=path.substr(3);
    if (leaf.size()>72 || !std::iswalnum(leaf.front()) || !std::iswalnum(leaf.back())
            || !std::all_of(leaf.begin(),leaf.end(),[](wchar_t ch){return std::iswalnum(ch) || ch==L'-' || ch==L'_' || ch==L' ';}))
        return false;
    const auto attr=GetFileAttributesW(path.c_str());
    return attr==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND;
}

bool defaultMenuFolder(const WizardPage &page)
{
    if (!page.editable || !contains(page.contents,{L"select start menu folder",L"选择开始菜单文件夹"})) return false;
    DWORD_PTR length=0;
    if (!SendMessageTimeoutW(page.editable,WM_GETTEXTLENGTH,0,0,SMTO_ABORTIFHUNG,100,&length) || !length || length>=160)
        return false;
    const auto folder=labelText(page.editable);
    if (folder.size()!=length || folder.front()==L'\\' || folder.back()==L'\\'
            || folder.find_first_of(L":/%*?\"<>|")!=folder.npos || folder.find(L"..")!=folder.npos)
        return false;
    return std::none_of(folder.begin(),folder.end(),[](wchar_t c){return c<32;});
}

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
    if (enabled && (!_wcsicmp(name,L"Edit") || !_wcsicmp(name,L"TEdit") || !_wcsicmp(name,L"TNewEdit")) && !(style&ES_READONLY)) {
        if (page.editable || (style&ES_PASSWORD))
            page.manual=true;
        else
            page.editable=window;
    }
    if (enabled && (!_wcsicmp(name,L"ComboBox") || !_wcsicmp(name,L"ListBox")
                 || !_wcsicmp(name,L"SysTreeView32") || !_wcsicmp(name,L"ThunderRT6TextBox")
                 || !_wcsicmp(name,L"ThunderRT6ComboBox") || !_wcsicmp(name,L"ThunderRT6ListBox")))
        page.manual=true;
    if (!_wcsicmp(name,L"SysLink")) {
        const auto label=labelText(window);
        page.linkedLicenseConsent|=contains(label,{L"by installing",L"by clicking",L"安装即",L"点击即"})
            && contains(label,{L"you agree",L"you accept",L"同意",L"接受"})
            && contains(label,{L"license",L"licence",L"terms and conditions",L"terms of use",L"许可协议",L"使用条款"});
        return TRUE;
    }
    if (!_wcsicmp(name,L"Static") || !_wcsicmp(name,L"TNewStaticText") || !_wcsicmp(name,L"ThunderRT6Label")) {
        const auto label=labelText(window);
        page.contents+=L'\n'+label;
        page.manual|=!page.licenseConsent && contains(label,{L"license agreement",L"terms and conditions",L"accept the terms",
                                     L"许可协议",L"许可证协议",L"使用条款",L"同意协议"});
    }
    if (!_wcsicmp(name,L"ThunderRT6CheckBox") || !_wcsicmp(name,L"ThunderRT6OptionButton")) {
        page.manual|=enabled;
        return TRUE;
    }
    if (_wcsicmp(name,L"Button") && _wcsicmp(name,L"TNewButton") && _wcsicmp(name,L"TButton")
            && _wcsicmp(name,L"TNewRadioButton") && _wcsicmp(name,L"TRadioButton")
            && _wcsicmp(name,L"TNewCheckBox") && _wcsicmp(name,L"TCheckBox") && _wcsicmp(name,L"ThunderRT6CommandButton"))
        return TRUE;
    const auto label=buttonLabel(labelText(window));
    page.contents+=L'\n'+label;
    page.navigation|=label==L"cancel" || label==L"back" || label==L"取消" || label==L"上一步" || label==L"返回";
    if (!enabled)
        return TRUE;
    const auto type=style&BS_TYPEMASK;
    static const std::set<std::wstring> accept{L"i agree",L"i accept",L"i accept the agreement",
        L"i accept the terms in the license agreement",L"i accept the terms of the license agreement",
        L"我同意",L"我接受",L"我接受协议",L"我接受许可协议中的条款"};
    static const std::set<std::wstring> decline{L"i do not accept",L"i do not accept the agreement",
        L"i do not accept the terms in the license agreement",L"i do not accept the terms of the license agreement",
        L"我不接受",L"我不接受协议"};
    if (page.licenseConsent && accept.count(label)) {
        page.manual|=page.hasAgreement;
        page.hasAgreement=true;
        const bool check=type==BS_CHECKBOX || type==BS_AUTOCHECKBOX || type==BS_RADIOBUTTON || type==BS_AUTORADIOBUTTON;
        DWORD_PTR state=0;
        if (check && !SendMessageTimeoutW(window,BM_GETCHECK,0,0,SMTO_ABORTIFHUNG,100,&state))
            page.manual=true;
        else if (!check || state!=BST_CHECKED)
            page.agreement=window;
        return TRUE;
    }
    if (page.licenseConsent && decline.count(label) && (type==BS_RADIOBUTTON || type==BS_AUTORADIOBUTTON))
        return TRUE;
    const bool menuCheckbox=type==BS_CHECKBOX || type==BS_AUTOCHECKBOX || type==BS_3STATE || type==BS_AUTO3STATE
        || !_wcsicmp(name,L"TNewCheckBox") || !_wcsicmp(name,L"TCheckBox");
    if (menuCheckbox && (label==L"don't create a start menu folder"
            || label==L"do not create a start menu folder" || label==L"不创建开始菜单文件夹")) {
        page.menuFolderOption=true;
        return TRUE;
    }
    if (!_wcsicmp(name,L"Button") && (type==BS_RADIOBUTTON || type==BS_AUTORADIOBUTTON)) {
        wchar_t user[256]{}; DWORD length=std::size(user);
        std::wstring current;
        if (GetUserNameW(user,&length)) {
            current=L"only for me ("+std::wstring(user)+L")";
            std::transform(current.begin(),current.end(),current.begin(),[](wchar_t c){return std::towlower(c);});
        }
        const bool perUser=label==L"only for me" || (!current.empty() && label==current);
        const bool allUsers=label==L"anyone who uses this computer (all users)";
        DWORD_PTR state=0;
        if ((perUser || allUsers) && SendMessageTimeoutW(window,BM_GETCHECK,0,0,SMTO_ABORTIFHUNG,100,&state)
                && (state==BST_CHECKED || state==BST_UNCHECKED)) {
            page.scopeChoices.push_back({window,perUser,state==BST_CHECKED});
            return TRUE;
        }
    }
    if (type==BS_CHECKBOX || type==BS_AUTOCHECKBOX || type==BS_RADIOBUTTON || type==BS_AUTORADIOBUTTON
            || type==BS_3STATE || type==BS_AUTO3STATE) {
        page.manual=true;
        return TRUE;
    }
    if ((type==BS_PUSHBUTTON || type==BS_DEFPUSHBUTTON) && (label==L"ok" || label==L"确定"))
        page.confirmDestination=window;
    if ((type==BS_PUSHBUTTON || type==BS_DEFPUSHBUTTON) && (label==L"close" || label==L"关闭")) {
        page.ambiguousClose|=page.closeCompleted!=nullptr;
        page.closeCompleted=window;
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

unsigned minimumInternetExplorer(const std::wstring &contents)
{
    std::wstring text=contents;
    std::transform(text.begin(),text.end(),text.begin(),[](wchar_t ch){return std::towlower(ch);});
    for (const std::wstring prefix : {L" needs at least internet explorer ",L" requires internet explorer "}) {
        const auto offset=text.find(prefix);
        if (offset==text.npos) continue;
        const auto start=offset+prefix.size();
        auto end=start;
        unsigned version=0;
        while (end<text.size() && text[end]>=L'0' && text[end]<=L'9' && end-start<2)
            version=10*version+unsigned(text[end++]-L'0');
        if (version<6 || version>11) continue;
        for (const std::wstring suffix : {L" or newer",L" or higher",L" or later"}) {
            if (text.compare(end,suffix.size(),suffix)!=0) continue;
            const auto after=end+suffix.size();
            if (after==text.size() || text[after]==L'.' || std::iswspace(text[after]))
                return version;
        }
    }
    return 0;
}

std::wstring processImagePath(DWORD pid)
{
    const auto process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process) return {};
    wchar_t image[32768]{};
    DWORD size=std::size(image);
    const bool read=QueryFullProcessImageNameW(process,0,image,&size);
    CloseHandle(process);
    if (!read) return {};
    return std::wstring(image,size);
}

std::wstring processExecutableName(DWORD pid)
{
    const auto path=processImagePath(pid);
    const auto slash=path.find_last_of(L"\\/");
    return slash==path.npos?path:path.substr(slash+1);
}

struct InstallerWindows {
    const std::set<DWORD> &processes;
    HWND window = nullptr;
    DWORD owner = 0;
    unsigned count = 0;
    std::wstring frameworkDownload;
    std::set<DWORD> installShieldOwners;
    std::set<DWORD> frameworkExtractionOwners;
    unsigned internetExplorerMinimum=0;
    HWND missingRequirement=nullptr;
    HWND windows10Requirement=nullptr;
    HWND windows10Confirm=nullptr;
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
        const auto title=text(window);
        const std::wstring suffix=L" - InstallShield Wizard";
        if (title.size()>suffix.size() && !_wcsicmp(title.c_str()+title.size()-suffix.size(),suffix.c_str()))
            windows.installShieldOwners.insert(pid);
        if (!_wcsicmp(title.c_str(),L"Extracting files")
                && !_wcsicmp(processExecutableName(pid).c_str(),L"dotnetfx45_full_setup.exe"))
            windows.frameworkExtractionOwners.insert(pid);
        WizardPage page;
        EnumChildWindows(window,wizardControl,reinterpret_cast<LPARAM>(&page));
        wchar_t kind[32]{};
        GetClassNameW(window,kind,std::size(kind));
        if (!_wcsicmp(kind,L"#32770")) {
            if (page.confirmDestination && !page.editable && !page.button && !page.navigation) {
                windows.internetExplorerMinimum=minimumInternetExplorer(page.contents);
                // Only a complete, installer-owned modal with an explicit x64 minimum.
                static const std::wregex requiredWindows(
                    LR"((?:^|\n)[^\n]{1,120} requires windows 10 64-bit\.?(?:\n|$))",
                    std::regex_constants::icase);
                if (IsWindowEnabled(window) && contains(title,{L"setup",L"install",L"安装"})
                        && std::regex_search(page.contents,requiredWindows)) {
                    windows.windows10Requirement=window;
                    windows.windows10Confirm=page.confirmDestination;
                }
            }
        }
        if (!_wcsicmp(title.c_str(),L"Missing Requirement")) {
            static const std::wregex download(LR"((?:^|\n)download[ \t]+install(?:\n|$))");
            static const std::wregex cancel(LR"((?:^|\n)cancel install(?:\n|$))");
            if (!page.editable && std::regex_search(page.contents,download) && std::regex_search(page.contents,cancel))
                windows.missingRequirement=window;
        }
        if (!_wcsicmp(title.c_str(),L"File Download")) {
            static const std::wregex payload(LR"((?:^|\n)ndp(4[5-8][0-9]?)-kb[0-9]{6,8}-web\.exe(?: |\n|$))",
                                              std::regex_constants::icase);
            std::wsmatch match;
            if (contains(page.contents,{L"download.microsoft.com"}) && std::regex_search(page.contents,match,payload))
                windows.frameworkDownload=match[1].str();
        } else {
            static const std::wregex requirement(
                LR"(this application requires the \.net framework 4\.([5-8])(?:\.([0-9]))?(?: or above)?\. click)",
                std::regex_constants::icase);
            std::wsmatch match;
            if (std::regex_search(page.contents,match,requirement)
                    && contains(page.contents,{L"install button"}))
                windows.frameworkDownload=L"4"+match[1].str()+match[2].str();
        }
    }
    return TRUE;
}

bool nativeFramework45Registered()
{
    for (const REGSAM view : {KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
        HKEY key=nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full",
                          0,KEY_QUERY_VALUE|view,&key)!=ERROR_SUCCESS)
            continue;
        DWORD release=0, type=0, size=sizeof(release);
        const auto result=RegQueryValueExW(key,L"Release",nullptr,&type,reinterpret_cast<BYTE *>(&release),&size);
        RegCloseKey(key);
        if (result==ERROR_SUCCESS && type==REG_DWORD && release>=378389) return true;
    }
    return false;
}

void reportFrameworkExtraction(const InstallerWindows &windows,DWORD root,bool &waiting)
{
    const bool wrapperVisible=windows.installShieldOwners.count(root);
    const bool extractionSeen=std::any_of(windows.frameworkExtractionOwners.cbegin(),windows.frameworkExtractionOwners.cend(),
                                         [root](DWORD owner) { return owner!=root; });
    // The extraction splash closes before its prerequisite setup has finished.
    const bool observed=wrapperVisible && (extractionSeen || waiting) && !nativeFramework45Registered();
    if (observed==waiting) return;
    waiting=observed;
    std::puts(observed?"exeharbor framework extraction=NDP45":"exeharbor framework extraction=finished");
    std::fflush(stdout);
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

std::wstring recordText(MSIHANDLE record,unsigned field);

std::wstring declaredLicenseArgument(const wchar_t *file)
{
    MSIHANDLE raw=0,rawView=0;
    if (MsiOpenDatabaseW(file,MSIDBOPEN_READONLY,&raw)!=ERROR_SUCCESS) return {};
    PMSIHANDLE db=raw;
    if (MsiDatabaseOpenViewW(db,L"SELECT `Action`, `Condition` FROM `InstallExecuteSequence`",&rawView)!=ERROR_SUCCESS) return {};
    PMSIHANDLE view=rawView;
    if (MsiViewExecute(view,0)!=ERROR_SUCCESS) return {};
    static const std::wregex guard(LR"msi(AND\s*\(\s*NOT\s*\(\s*(IACCEPT[A-Z0-9_]{1,48}LICENSETERMS)\s*~?=\s*"YES"\s*\)\s*\)\s*$)msi");
    std::set<std::wstring> properties;
    for (unsigned n=0;n<4096;++n) {
        MSIHANDLE row=0;
        const auto status=MsiViewFetch(view,&row);
        if (status==ERROR_NO_MORE_ITEMS) break;
        if (status!=ERROR_SUCCESS || n==4095) return {};
        PMSIHANDLE item=row;
        if (!contains(recordText(item,1),{L"accept"}) || !contains(recordText(item,1),{L"licenseterms"})) continue;
        const auto condition=recordText(item,2);
        std::wsmatch match;
        if (std::regex_search(condition,match,guard)) properties.insert(match[1].str());
    }
    return properties.size()==1?*properties.begin()+L"=YES":std::wstring{};
}

void stageInnoArchive(const std::wstring &directory,const std::wstring &archive,const std::wstring &name,
                      std::set<std::wstring> &staged)
{
    WIN32_FIND_DATAW entry{};
    const auto search=FindFirstFileW((directory+L"\\is-?????.tmp").c_str(),&entry);
    if (search==INVALID_HANDLE_VALUE)
        return;
    do {
        if (!(entry.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) || (entry.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        const std::wstring folder(entry.cFileName);
        if (folder.size()!=12 || _wcsnicmp(folder.c_str(),L"is-",3) || _wcsicmp(folder.c_str()+8,L".tmp")
                || folder.find_first_not_of(L"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",3)<8
                || staged.count(folder))
            continue;
        const auto target=directory+L'\\'+folder+L'\\'+name;
        if (CreateHardLinkW(target.c_str(),archive.c_str(),nullptr))
            staged.insert(folder);
    } while (FindNextFileW(search,&entry));
    FindClose(search);
}

int runSetup(int argc,wchar_t **argv,bool msi,bool licenseConsent=false,bool nsisDestination=false,bool innoArchive=false)
{
    const auto program=msi?msiExecutable():std::wstring(argv[2]);
    if (program.empty())
        return 2;
    std::wstring archiveDirectory,archiveFile,archiveName;
    if (innoArchive) {
        archiveDirectory=argv[3];
        archiveFile=argv[4];
        archiveName=argv[5];
        if (archiveName.size()>128 || archiveName.size()<5 || archiveName.front()==L'.'
                || archiveName.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")!=archiveName.npos
                || _wcsicmp(archiveName.c_str()+archiveName.size()-4,L".zip")
                || !SetEnvironmentVariableW(L"TEMP",archiveDirectory.c_str())
                || !SetEnvironmentVariableW(L"TMP",archiveDirectory.c_str()))
            return 2;
    }
    auto arguments=quoteArgument(program);
    if (msi)
        arguments+=L" /i";
    const std::wstring destination=nsisDestination && argc>3?argv[argc-1]:L"";
    if (nsisDestination && (destination.size()<6 || destination.compare(0,3,L"/D=")!=0
            || !((destination[3]>=L'A' && destination[3]<=L'Z') || (destination[3]>=L'a' && destination[3]<=L'z'))
            || destination[4]!=L':' || destination[5]!=L'\\'
            || destination.find_first_of(L"\t\r\n\"")!=destination.npos))
        return 2;
    for (int index=msi?2:innoArchive?6:3;index<argc-(nsisDestination?1:0);++index)
        arguments+=L' '+quoteArgument(argv[index]);
    // NSIS consumes the unquoted remainder of the command line after /D=.
    if (nsisDestination)
        arguments+=L' '+destination;
    if (msi && licenseConsent) {
        const auto property=declaredLicenseArgument(argv[2]);
        if (!property.empty()) {
            arguments+=L' '+quoteArgument(property);
            std::puts("exeharbor installer license accepted by declared MSI property");
        }
    }
    STARTUPINFOW startup{};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(),arguments.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&process)) {
        std::fprintf(stderr,"installer start error=%lu\n",GetLastError());
        return 2;
    }
    CloseHandle(process.hThread);
    DWORD wait=WAIT_TIMEOUT;
    bool reported=false;
    std::set<std::wstring> stagedArchives;
    bool frameworkExtraction=false;
    HWND prerequisite=nullptr;
    while ((wait=WaitForSingleObject(process.hProcess,innoArchive?8:msi || reported?INFINITE:1000))==WAIT_TIMEOUT) {
        if (innoArchive) {
            stageInnoArchive(archiveDirectory,archiveFile,archiveName,stagedArchives);
            continue;
        }
        InstallerWindows windows{installerProcesses(process.dwProcessId)};
        EnumWindows(installerWindow,reinterpret_cast<LPARAM>(&windows));
        reportFrameworkExtraction(windows,process.dwProcessId,frameworkExtraction);
        if (windows.missingRequirement && windows.missingRequirement==prerequisite && argc>3) {
            std::puts("exeharbor installer prerequisite=missing-requirement");
            CloseHandle(process.hProcess);
            return ERROR_INSTALL_FAILURE;
        }
        prerequisite=windows.missingRequirement;
        if (!windows.frameworkDownload.empty()) {
            std::printf("exeharbor framework download=NDP%ls\n",windows.frameworkDownload.c_str());
            std::fflush(stdout);
            reported=true;
        }
    }
    if (wait!=WAIT_OBJECT_0) {
        CloseHandle(process.hProcess);
        return 2;
    }
    if (!stagedArchives.empty())
        std::puts("exeharbor inno archive staged");
    return installerExitCode(process.hProcess,msi);
}

struct ReviewedVisualWizard {
    struct Sample { unsigned x, y; unsigned long rgb; };

    std::wstring title;
    std::wstring owner;
    unsigned width=0;
    unsigned height=0;
    POINT button{};
    std::array<Sample,4> samples{};
};

bool parseVisualWizard(wchar_t *const *args,ReviewedVisualWizard &profile)
{
    profile.title=args[0];
    profile.owner=args[1];
    if (profile.title.empty() || profile.owner.empty() || profile.owner.find_first_of(L"\\/:")!=profile.owner.npos)
        return false;
    unsigned x=0, y=0;
    int end=0;
    if (std::swscanf(args[2],L"%u,%u,%u,%u%n",&profile.width,&profile.height,&x,&y,&end)!=4
            || args[2][end] || profile.width<64 || profile.height<40 || profile.width>8192
            || profile.height>8192 || x>=profile.width || y>=profile.height)
        return false;
    profile.button={static_cast<LONG>(x),static_cast<LONG>(y)};
    for (size_t i=0;i<profile.samples.size();++i) {
        auto &sample=profile.samples[i];
        end=0;
        if (std::swscanf(args[3+i],L"%u,%u,%6lx%n",&sample.x,&sample.y,&sample.rgb,&end)!=3
                || args[3+i][end] || sample.x>=profile.width || sample.y>=profile.height || sample.rgb>0xffffff)
            return false;
    }
    return true;
}

HWND matchingVisualButton(HWND window,DWORD processId,const ReviewedVisualWizard &profile,POINT &local)
{
    RECT bounds{};
    if (text(window)!=profile.title || !GetWindowRect(window,&bounds)
            || bounds.right-bounds.left!=static_cast<LONG>(profile.width)
            || bounds.bottom-bounds.top!=static_cast<LONG>(profile.height))
        return nullptr;
    if (_wcsicmp(processExecutableName(processId).c_str(),profile.owner.c_str()))
        return nullptr;

    const POINT button{bounds.left+profile.button.x,bounds.top+profile.button.y};
    const auto target=WindowFromPoint(button);
    DWORD owner=0;
    GetWindowThreadProcessId(target,&owner);
    if (!target || owner!=processId || GetAncestor(target,GA_ROOT)!=window || !IsWindowEnabled(target))
        return nullptr;
    const auto screen=GetDC(nullptr);
    if (!screen) return nullptr;
    const bool rendered=std::all_of(profile.samples.cbegin(),profile.samples.cend(),[&](const auto &sample) {
        const POINT at{bounds.left+static_cast<LONG>(sample.x),bounds.top+static_cast<LONG>(sample.y)};
        if (GetAncestor(WindowFromPoint(at),GA_ROOT)!=window) return false;
        const auto color=GetPixel(screen,at.x,at.y);
        return color!=CLR_INVALID
            && std::abs(int(GetRValue(color))-int((sample.rgb>>16)&255))<=12
            && std::abs(int(GetGValue(color))-int((sample.rgb>>8)&255))<=12
            && std::abs(int(GetBValue(color))-int(sample.rgb&255))<=12;
    });
    ReleaseDC(nullptr,screen);
    local=button;
    return rendered && ScreenToClient(target,&local)?target:nullptr;
}


bool clickVisualButton(HWND button,const POINT &local)
{
    const auto position=MAKELPARAM(local.x,local.y);
    return PostMessageW(button,WM_MOUSEMOVE,0,position)
        && PostMessageW(button,WM_LBUTTONDOWN,MK_LBUTTON,position)
        && PostMessageW(button,WM_LBUTTONUP,0,position);
}

struct GuideWindow {
    const wchar_t *entry;
    const std::wstring &title;
    HWND window=nullptr;
    DWORD processId=0;
    unsigned matches=0;
};

BOOL CALLBACK findGuideWindow(HWND window,LPARAM parameter)
{
    auto &search=*reinterpret_cast<GuideWindow *>(parameter);
    if (!IsWindowVisible(window) || !IsWindowEnabled(window) || IsIconic(window) || text(window)!=search.title)
        return TRUE;
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    if (!pid || _wcsicmp(processImagePath(pid).c_str(),search.entry))
        return TRUE;
    search.window=window;
    search.processId=pid;
    return ++search.matches<2;
}

int advanceReviewedGuide(const wchar_t *entry,const ReviewedVisualWizard &profile)
{
    GuideWindow first{entry,profile.title};
    EnumWindows(findGuideWindow,reinterpret_cast<LPARAM>(&first));
    if (first.matches!=1)
        return 3;
    POINT before{};
    const auto button=matchingVisualButton(first.window,first.processId,profile,before);
    if (!button)
        return 3;
    Sleep(130);
    GuideWindow second{entry,profile.title};
    EnumWindows(findGuideWindow,reinterpret_cast<LPARAM>(&second));
    POINT after{};
    if (second.matches!=1 || second.window!=first.window || second.processId!=first.processId
            || matchingVisualButton(second.window,second.processId,profile,after)!=button
            || before.x!=after.x || before.y!=after.y || GetForegroundWindow()!=second.window)
        return 3;
    POINT original{};
    if (!ClientToScreen(button,&after) || !GetCursorPos(&original) || !SetCursorPos(after.x,after.y))
        return 3;
    INPUT mouse[2]{};
    mouse[0].type=mouse[1].type=INPUT_MOUSE;
    mouse[0].mi.dwFlags=MOUSEEVENTF_LEFTDOWN;
    mouse[1].mi.dwFlags=MOUSEEVENTF_LEFTUP;
    const bool clicked=WindowFromPoint(after)==button && GetForegroundWindow()==second.window
        && SendInput(std::size(mouse),mouse,sizeof(INPUT))==std::size(mouse);
    Sleep(130);
    POINT current{};
    if (GetCursorPos(&current) && current.x==after.x && current.y==after.y)
        SetCursorPos(original.x,original.y);
    if (!clicked)
        return 3;
    std::printf("{\"observation_window\":\"%p\"}\n",static_cast<void *>(first.window));
    return 0;
}

int driveInstaller(const std::wstring &file,bool msi,bool licenseConsent,const std::wstring &log,const std::wstring &directory,
                   bool extract,const ReviewedVisualWizard *visual = nullptr)
{
    std::setvbuf(stdout,nullptr,_IONBF,0);
    if (file.empty() || file.find_first_of(L"\"\r\n")!=file.npos)
        return 2;
    if (log.find_first_of(L"\"\r\n")!=log.npos)
        return 2;
    const auto program=msi?msiExecutable():file;
    if (program.empty())
        return 2;
    std::wstring arguments=L'"'+program+L'"';
    if (msi)
        arguments+=L" /i \""+file+L"\" /norestart";
    if (!directory.empty()) {
        if (msi || directory.rfind(L"C:\\",0)!=0 || directory.find_first_of(L"\"\r\n")!=directory.npos
                || directory.find(L"..")!=directory.npos)
            return 2;
        arguments+=(extract?L" \"/extract:":L" \"/DIR=")+directory+L"\"";
    }
    if (msi && !log.empty())
        arguments+=L" /L*V! \""+log+L"\"";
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
    HWND previousVisual=nullptr;
    bool visualClicked=false;
    HWND prerequisite=nullptr, previousWindows10Requirement=nullptr;
    std::wstring lastPage, clickedPage;
    unsigned actions=0;
    bool paused=false;
    std::wstring reportedDownload;
    bool frameworkExtraction=false;
    unsigned reportedInternetExplorer=0;
    while (WaitForSingleObject(process.hProcess,300)==WAIT_TIMEOUT) {
        const auto processes=installerProcesses(process.dwProcessId);
        InstallerWindows windows{processes};
        EnumWindows(installerWindow,reinterpret_cast<LPARAM>(&windows));
        reportFrameworkExtraction(windows,process.dwProcessId,frameworkExtraction);
        if (windows.missingRequirement && windows.missingRequirement==prerequisite) {
            std::puts("exeharbor installer prerequisite=missing-requirement");
            CloseHandle(process.hProcess);
            return ERROR_INSTALL_FAILURE;
        }
        prerequisite=windows.missingRequirement;
        if (windows.windows10Requirement && windows.windows10Requirement==previousWindows10Requirement
                && windows.windows10Confirm && IsWindowEnabled(windows.windows10Confirm)) {
            std::puts("exeharbor wizard prerequisite=windows10-x64");
            DWORD_PTR reply=0;
            SendMessageTimeoutW(windows.windows10Confirm,BM_CLICK,0,0,SMTO_ABORTIFHUNG,1000,&reply);
            if (WaitForSingleObject(process.hProcess,3000)==WAIT_TIMEOUT)
                TerminateProcess(process.hProcess,ERROR_INSTALL_FAILURE);
            CloseHandle(process.hProcess);
            return ERROR_INSTALL_FAILURE;
        }
        previousWindows10Requirement=windows.windows10Requirement;
        if (windows.internetExplorerMinimum && windows.internetExplorerMinimum!=reportedInternetExplorer) {
            reportedInternetExplorer=windows.internetExplorerMinimum;
            std::printf("exeharbor wizard host=internet-explorer minimum=%u\n",reportedInternetExplorer);
            std::fflush(stdout);
        }
        if (windows.internetExplorerMinimum) continue;
        if (!windows.frameworkDownload.empty() && windows.frameworkDownload!=reportedDownload) {
            reportedDownload=windows.frameworkDownload;
            std::printf("exeharbor framework download=NDP%ls\n",reportedDownload.c_str());
        }
        if (!windows.frameworkDownload.empty())
            continue;
        if (windows.count!=1 || !IsWindowEnabled(windows.window)) {
            previous=nullptr;
            previousVisual=nullptr;
            continue;
        }
        if (visual && !visualClicked) {
            POINT local{};
            const auto button=matchingVisualButton(windows.window,windows.owner,*visual,local);
            if (button && button==previousVisual) {
                visualClicked=true;
                if (clickVisualButton(button,local))
                    std::puts("wizard action=reviewed_visual_install");
            }
            previousVisual=button;
            if (button) continue;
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
        page.licenseConsent=licenseConsent;
        page.manual=!licenseConsent && contains(page.contents,{L"license agreement",L"许可协议"});
        EnumChildWindows(windows.window,wizardControl,reinterpret_cast<LPARAM>(&page));
        if (!page.scopeChoices.empty() && !defaultCurrentUserScope(page))
            page.manual=true;
        const bool license=page.linkedLicenseConsent || contains(page.contents,{L"license agreement",L"terms and conditions",L"i agree",L"i accept",
                                                  L"许可协议",L"使用条款",L"我同意",L"我接受"});
        const bool terms=page.linkedLicenseConsent || contains(page.contents,{L"license",L"licence",L"terms and conditions",L"terms of use",
            L"accept the agreement",L"许可协议",L"使用条款",L"接受协议"});
        const bool manualControls=page.manual;
        const bool menuFolder=defaultMenuFolder(page);
        const bool installFolder=defaultInstallDirectory(page);
        page.manual|=(license && !page.hasAgreement) || (page.hasAgreement && !terms)
            || (page.menuFolderOption && !menuFolder) || (page.editable && !menuFolder && !installFolder);
        if (installFolder && !page.button && page.confirmDestination) {
            page.button=page.confirmDestination;
            page.action="confirm_destination";
        }
        // Close only a positively identified, unambiguous successful setup page.
        // Closing the wizard is not itself evidence of product readiness.
        const bool completed=(contains(page.contents,{L"installation complete"})
                              && contains(page.contents,{L"setup was completed successfully"}))
            || (contains(page.contents,{L"安装完成"}) && contains(page.contents,{L"安装成功"}));
        const bool warning=contains(page.contents,{L"failed",L"error",L"unsuccessful",L"restart",L"reboot",
                                                   L"失败",L"错误",L"重启",L"重新启动"});
        if (!page.manual && !page.button && !page.ambiguousClose && page.closeCompleted && completed && !warning
                && contains(title,{L"setup",L"install",L"安装"})) {
            page.button=page.closeCompleted;
            page.action="close_completed";
        }
        if (page.agreement && terms) {
            page.button=page.agreement;
            page.action="accept_license";
        }
        if (page.manual && !license && !terms && !_wcsicmp(name,L"#32770")) {
            if (const auto confirm=defaultInstallerLanguage(windows.window)) {
                page.button=confirm;
                page.action="confirm_default_language";
                page.navigation=true;
                page.manual=false;
            }
        }
        if (page.manual!=paused) {
            if (page.manual) {
                std::printf("wizard paused=manual_input reason=%s\n",license?"license":page.editable?"input":"selection");
                std::printf("wizard controls manual=%d menu_path=%d install_path=%d menu_option=%d edit=%d\n",
                            manualControls,menuFolder,installFolder,page.menuFolderOption,page.editable!=nullptr);
            } else
                std::puts("wizard resumed");
        }
        paused=page.manual;
        if (!page.manual && page.navigation && page.button && actions<24
                && page.button==previous && page.contents==lastPage
                && (page.button!=clicked || page.contents!=clickedPage)) {
            DWORD owner=0;
            GetWindowThreadProcessId(page.button,&owner);
            if (owner==windows.owner && IsWindowVisible(page.button) && IsWindowEnabled(page.button)
                    && (page.scopeChoices.empty() || defaultCurrentUserScope(page))) {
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
    // The Property table is untrusted package metadata. Treat a coherent host
    // declaration as a candidate, never as proof that the host is installed.
    std::wstring host, hostVersion, hostExe;
    MSIHANDLE db=0,view=0;
    if (MsiOpenDatabaseW(file,MSIDBOPEN_READONLY,&db)==ERROR_SUCCESS) {
        if (MsiDatabaseOpenViewW(db,L"SELECT `Property`,`Value` FROM `Property`",&view)==ERROR_SUCCESS
                && MsiViewExecute(view,0)==ERROR_SUCCESS) {
            for (unsigned i=0;i<4096;++i) {
                MSIHANDLE row=0;
                if (MsiViewFetch(view,&row)!=ERROR_SUCCESS) break;
                wchar_t key[128]{},value[128]{};
                DWORD keyLen=std::size(key),valueLen=std::size(value);
                if (MsiRecordGetStringW(row,1,key,&keyLen)==ERROR_SUCCESS
                        && MsiRecordGetStringW(row,2,value,&valueLen)==ERROR_SUCCESS) {
                    if (!_wcsicmp(key,L"HostName")) host.assign(value,valueLen);
                    else if (!_wcsicmp(key,L"MinimumVersion")) hostVersion.assign(value,valueLen);
                    else if (!_wcsicmp(key,L"TARGETEXE")) hostExe.assign(value,valueLen);
                }
                MsiCloseHandle(row);
            }
        }
        if (view) MsiCloseHandle(view);
        MsiCloseHandle(db);
    }
    const auto printable=[](const std::wstring &v) {
        return !v.empty() && std::none_of(v.begin(),v.end(),[](wchar_t ch) { return std::iswcntrl(ch); });
    };
    const bool versionValid=printable(hostVersion) && std::all_of(hostVersion.begin(),hostVersion.end(),
        [](wchar_t ch) { return (ch>=L'0' && ch<=L'9') || ch==L'.'; });
    const bool exeValid=printable(hostExe) && hostExe.size()>4
        && !_wcsicmp(hostExe.c_str()+hostExe.size()-4,L".exe")
        && hostExe.find_first_of(L"\\/:*?\"<>|")==std::wstring::npos;
    std::printf("{\"msi_platform\":\"x64\",\"msi_minimum_installer\":%d",minimum);
    if (printable(host) && versionValid && exeValid) {
        std::printf(",\"msi_declared_host_candidate\":"); jsonText(host);
        std::printf(",\"msi_declared_host_minimum\":"); jsonText(hostVersion);
        std::printf(",\"msi_declared_host_executable\":"); jsonText(hostExe);
    }
    std::puts("}");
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
void printDesktopFile(MSIHANDLE view,MSIHANDLE params,bool &first,int priority,const std::wstring &expectedName,
                      const std::wstring &startupService = {})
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
            const bool namedProduct=expectedName.empty() || (suffix && !_wcsicmp(expectedName.c_str(),std::wstring(name,suffix-name).c_str()));
            if (suffix && !_wcsicmp(suffix,L".exe") && namedProduct) {
                std::printf("%s{\"name\":",first?"":",");
                jsonText(name);
                std::printf(",\"size\":%d,\"priority\":%d",size,priority);
                if (!startupService.empty()) {
                    std::printf(",\"startup_service\":");
                    jsonText(startupService);
                }
                std::putchar('}');
                first=false;
            }
        }
        MsiCloseHandle(entry);
    }
    MsiViewClose(view);
}

// A ServiceInstall row names the component whose key file the SCM must launch.
void printComponentExecutable(MSIHANDLE components,MSIHANDLE files,const std::wstring &component,
                              bool &first,int priority,const std::wstring &expectedName = {},
                              const std::wstring &startupService = {})
{
    PMSIHANDLE params=MsiCreateRecord(1);
    if (!components || component.empty() || MsiRecordSetStringW(params,1,component.c_str())!=ERROR_SUCCESS
            || MsiViewExecute(components,params)!=ERROR_SUCCESS)
        return;
    MSIHANDLE key=0;
    if (MsiViewFetch(components,&key)==ERROR_SUCCESS) {
        printDesktopFile(files,key,first,priority,expectedName,startupService);
        MsiCloseHandle(key);
    }
    MsiViewClose(components);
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
    if (MsiDatabaseOpenViewW(db,L"SELECT `Target`, `Arguments`, `Component_`, `Directory_`, `Name` FROM `Shortcut`",&shortcuts)==ERROR_SUCCESS
            && MsiViewExecute(shortcuts,0)==ERROR_SUCCESS) {
        for (unsigned n=0;n<256;++n) {
            MSIHANDLE row=0;
            if (MsiViewFetch(shortcuts,&row)!=ERROR_SUCCESS)
                break;
            wchar_t target[160]{};
            DWORD length=std::size(target);
            int priority=shortcutPriority(recordText(row,4),directories);
            std::wstring expectedName;
            if (priority>0 && MsiRecordDataSize(row,2)>0) {
                // Try the product executable without inherited parameters only for a same-name shortcut.
                expectedName=recordText(row,5);
                const auto separator=expectedName.find(L'|');
                if (separator!=expectedName.npos) expectedName.erase(0,separator+1);
                priority=expectedName.empty()?0:2;
            }
            if (priority>0 && MsiRecordGetStringW(row,1,target,&length)==ERROR_SUCCESS && length) {
                // In the Shortcut table, MSI resolves both file-reference forms to the same file.
                const bool direct=length>3 && target[0]==L'[' && (target[1]==L'#' || target[1]==L'!')
                    && target[length-1]==L']';
                if (direct)
                    target[length-1]=0;
                if (direct) {
                    PMSIHANDLE params=MsiCreateRecord(1);
                    if (MsiRecordSetStringW(params,1,target+2)==ERROR_SUCCESS)
                        printDesktopFile(files,params,first,priority,expectedName);
                } else if (target[0]!=L'[') {
                    printComponentExecutable(components,files,recordText(row,3),first,priority,expectedName);
                }
            }
            MsiCloseHandle(row);
        }
    }
    std::set<std::pair<std::wstring,std::wstring>> startedServices;
    MSIHANDLE rawControls=0;
    if (MsiDatabaseOpenViewW(db,L"SELECT `Name`, `Component_`, `Event` FROM `ServiceControl`",&rawControls)==ERROR_SUCCESS) {
        PMSIHANDLE controls=rawControls;
        if (MsiViewExecute(controls,0)==ERROR_SUCCESS)
            for (unsigned n=0;n<256;++n) {
                MSIHANDLE item=0;
                if (MsiViewFetch(controls,&item)!=ERROR_SUCCESS) break;
                PMSIHANDLE row=item;
                const auto event=MsiRecordGetInteger(row,3);
                if (event!=MSI_NULL_INTEGER && (event&msidbServiceControlEventStart))
                    startedServices.emplace(recordText(row,1),recordText(row,2));
            }
    }
    MSIHANDLE rawServices=0;
    if (MsiDatabaseOpenViewW(db,L"SELECT `ServiceType`, `Component_`, `Name`, `StartType` FROM `ServiceInstall`",&rawServices)==ERROR_SUCCESS) {
        PMSIHANDLE services=rawServices;
        if (MsiViewExecute(services,0)==ERROR_SUCCESS) {
            for (unsigned n=0;n<256;++n) {
                MSIHANDLE item=0;
                if (MsiViewFetch(services,&item)!=ERROR_SUCCESS) break;
                PMSIHANDLE row=item;
                if ((MsiRecordGetInteger(row,1)&0xff)==SERVICE_WIN32_OWN_PROCESS) {
                    const auto component=recordText(row,2);
                    const auto name=recordText(row,3);
                    const bool startup=MsiRecordGetInteger(row,4)==SERVICE_AUTO_START
                        && startedServices.count({name,component});
                    printComponentExecutable(components,files,component,first,1,{},startup?name:std::wstring{});
                }
            }
        }
    }
    if (components) MsiCloseHandle(components);
    if (files) MsiCloseHandle(files);
    if (shortcuts) MsiCloseHandle(shortcuts);
    MsiCloseHandle(db);
    std::puts("]}");
    return 0;
}

// Evaluate only platform predicates. Properties live in a separate inspection session.
bool platformCondition(const std::wstring &expression)
{
    static const std::set<std::wstring> allowed{L"Version9X",L"VersionNT",L"VersionNT64",L"WindowsBuild",
        L"MsiNTProductType",L"AND",L"OR",L"NOT"};
    bool version=false;
    for (size_t i=0;i<expression.size();) {
        const auto ch=expression[i];
        if (std::iswalpha(ch)) {
            const auto start=i++;
            while (i<expression.size() && std::iswalnum(expression[i])) ++i;
            const auto token=expression.substr(start,i-start);
            if (!allowed.count(token)) return false;
            version|=token==L"VersionNT" || token==L"VersionNT64";
        } else {
            if (!std::iswspace(ch) && !std::iswdigit(ch) && !std::wcschr(L"()=<>",ch)) return false;
            ++i;
        }
    }
    return version;
}

bool windows10Candidate(const wchar_t *source,const std::vector<std::wstring> &conditions)
{
    if (conditions.empty()) return false;
    MSIHANDLE raw=0;
    if (MsiOpenPackageExW(source,MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE,&raw)!=ERROR_SUCCESS) return false;
    PMSIHANDLE session=raw;
    const auto evaluate=[&](const wchar_t *version,const wchar_t *build) {
        if (MsiSetPropertyW(session,L"VersionNT",version)!=ERROR_SUCCESS
                || MsiSetPropertyW(session,L"VersionNT64",version)!=ERROR_SUCCESS
                || MsiSetPropertyW(session,L"WindowsBuild",build)!=ERROR_SUCCESS
                || MsiSetPropertyW(session,L"MsiNTProductType",L"1")!=ERROR_SUCCESS
                || MsiSetPropertyW(session,L"Version9X",nullptr)!=ERROR_SUCCESS) return MSICONDITION_ERROR;
        bool rejected=false;
        for (const auto &condition : conditions) {
            const auto result=MsiEvaluateConditionW(session,condition.c_str());
            if (result!=MSICONDITION_TRUE && result!=MSICONDITION_FALSE) return MSICONDITION_ERROR;
            rejected|=result==MSICONDITION_FALSE;
        }
        return rejected?MSICONDITION_FALSE:MSICONDITION_TRUE;
    };
    return evaluate(L"601",L"7601")==MSICONDITION_FALSE && evaluate(L"1000",L"19045")==MSICONDITION_TRUE;
}

// Only report a synchronous executable action whose embedded stream is present.
// Bind the observed action identifier as a value in the read-only MSI query.
int msiWebViewBootstrap(const wchar_t *file,const wchar_t *action)
{
    PMSIHANDLE database,view,row;
    PMSIHANDLE parameter=MsiCreateRecord(1);
    if (!parameter || MsiRecordSetStringW(parameter,1,action)!=ERROR_SUCCESS
            || MsiOpenDatabaseW(file,MSIDBOPEN_READONLY,&database)!=ERROR_SUCCESS
            || MsiDatabaseOpenViewW(database,L"SELECT `Type`,`Source`,`Target` FROM `CustomAction` WHERE `Action`=?",&view)!=ERROR_SUCCESS
            || MsiViewExecute(view,parameter)!=ERROR_SUCCESS || MsiViewFetch(view,&row)!=ERROR_SUCCESS)
        return 1;
    const auto type=MsiRecordGetInteger(row,1);
    const auto source=recordText(row,2);
    if ((type!=2 && type!=1026) || _wcsicmp(source.c_str(),L"MicrosoftEdgeWebview2Setup.exe")
            || _wcsicmp(recordText(row,3).c_str(),L"/silent /install"))
        return 1;
    PMSIHANDLE binaries,stream;
    if (MsiRecordSetStringW(parameter,1,source.c_str())!=ERROR_SUCCESS
            || MsiDatabaseOpenViewW(database,L"SELECT `Name` FROM `Binary` WHERE `Name`=?",&binaries)!=ERROR_SUCCESS
            || MsiViewExecute(binaries,parameter)!=ERROR_SUCCESS || MsiViewFetch(binaries,&stream)!=ERROR_SUCCESS)
        return 1;
    std::puts("{\"msi_webview2_bootstrap\":true}");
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
    std::vector<std::wstring> platform;
    for (unsigned index=0;index<64;++index) {
        MSIHANDLE record=0;
        if (MsiViewFetch(view,&record)!=ERROR_SUCCESS)
            break;
        const auto condition=recordText(record,1);
        if (!condition.empty()) {
            if (!first) std::putchar(',');
            jsonText(condition.c_str());
            first=false;
            if (platformCondition(condition)) platform.push_back(condition);
        }
        MsiCloseHandle(record);
    }
    std::printf("],\"win10_candidate\":%s}\n",windows10Candidate(file,platform)?"true":"false");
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

std::wstring msiPayloadDirectory(MSIHANDLE installed,const std::wstring &id)
{
    wchar_t path[4096]{};
    DWORD length=std::size(path);
    if (id.empty() || MsiGetTargetPathW(installed,id.c_str(),path,&length)!=ERROR_SUCCESS
            || length<=3 || _wcsnicmp(path,L"C:\\",3)!=0)
        return {};
    std::wstring directory(path,length);
    if (directory.back()==L'\\') directory.pop_back();
    for (size_t pos=3; pos<directory.size();) {
        const auto end=directory.find(L'\\',pos);
        const auto part=directory.substr(pos,end==directory.npos?end:end-pos);
        if (part.empty() || part.back()==L'.' || part.back()==L' ' || part.find_first_of(L":/*?\"<>|")!=part.npos)
            return {};
        const auto attributes=GetFileAttributesW(directory.substr(0,end).c_str());
        if (attributes==INVALID_FILE_ATTRIBUTES || !(attributes&FILE_ATTRIBUTE_DIRECTORY)
                || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))
            return {};
        if (end==directory.npos) break;
        pos=end+1;
    }
    return directory+L"\\";
}

// Per-user add-ins can register every component by registry key, with no file key path.
template <typename Query>
bool registryKeyedPayload(MSIHANDLE database,const std::wstring &product,const Query &rows,std::set<std::wstring> &files)
{
    PMSIHANDLE installed;
    if (MsiOpenProductW(product.c_str(),&installed)!=ERROR_SUCCESS
            || MsiDoActionW(installed,L"CostInitialize")!=ERROR_SUCCESS)
        return false;
    std::map<std::wstring,std::wstring> directories;
    std::map<std::wstring,std::array<DWORD,4>> hashes;
    if (MsiDatabaseIsTablePersistentW(database,L"MsiFileHash")==MSICONDITION_TRUE
            && !rows(L"SELECT `File_`,`HashPart1`,`HashPart2`,`HashPart3`,`HashPart4` FROM `MsiFileHash`",[&](MSIHANDLE row) {
        auto &hash=hashes[recordText(row,1)];
        for (unsigned i=0;i<hash.size();++i) hash[i]=static_cast<DWORD>(MsiRecordGetInteger(row,i+2));
        return true;
    })) return false;
    for (const auto *table : {L"Shortcut",L"ServiceInstall"}) {
        if (MsiDatabaseIsTablePersistentW(database,table)!=MSICONDITION_TRUE) continue;
        const auto query=std::wstring(L"SELECT * FROM `")+table+L"`";
        if (!rows(query.c_str(),[](MSIHANDLE) { return false; })) return false;
    }
    struct LiteralRegistration { HKEY root; std::wstring component,key,name,value; };
    std::map<std::wstring,LiteralRegistration> registrations;
    if (!rows(L"SELECT `Registry`,`Component_`,`Root`,`Key`,`Name`,`Value` FROM `Registry`",[&](MSIHANDLE row) {
        const int root=MsiRecordGetInteger(row,3);
        if (root!=1 && root!=2) return true;
        LiteralRegistration reg{root==1?HKEY_CURRENT_USER:HKEY_LOCAL_MACHINE,recordText(row,2),
                                recordText(row,4),recordText(row,5),recordText(row,6)};
        if (reg.key.empty() || reg.value.empty() || reg.value.front()==L'#' || reg.name==L"*"
                || reg.name==L"+" || reg.name==L"-" || (reg.key+reg.name+reg.value).find_first_of(L"[]")!=reg.key.npos)
            return true;
        registrations.emplace(recordText(row,1),reg);
        return true;
    })) return false;
    bool nonempty=false;
    const auto sql=L"SELECT `File`.`File`,`File`.`FileName`,`File`.`FileSize`,`Component`.`ComponentId`,"
                   L"`Component`.`Attributes`,`Component`.`Directory_`,`Component`.`KeyPath`,`Component`.`Component` FROM `File`,`Component` WHERE `File`.`Component_`=`Component`.`Component`";
    return rows(sql,[&](MSIHANDLE row) {
        const int attributes=MsiRecordGetInteger(row,5);
        if (attributes<0 || !(attributes&msidbComponentAttributesRegistryKeyPath) || recordText(row,7).empty())
            return false;
        const auto registration=registrations.find(recordText(row,7));
        if (recordText(row,4).empty() || registration==registrations.end()
                || registration->second.component!=recordText(row,8)) return false;
        const auto &reg=registration->second;
        const DWORD view=(attributes&msidbComponentAttributes64bit)?RRF_SUBKEY_WOW6464KEY:RRF_SUBKEY_WOW6432KEY;
        wchar_t value[4096]{};
        DWORD size=sizeof(value);
        if (RegGetValueW(reg.root,reg.key.c_str(),reg.name.c_str(),RRF_RT_REG_SZ|view,nullptr,value,&size)!=ERROR_SUCCESS
                || size!=(reg.value.size()+1)*sizeof(wchar_t) || reg.value!=value) return false;
        auto filename=recordText(row,2);
        const auto bar=filename.find(L'|');
        if (bar!=filename.npos) filename.erase(0,bar+1);
        if (filename.empty() || filename.back()==L'.' || filename.back()==L' ' || filename.find_first_of(L"\\/:*?\"<>|")!=filename.npos)
            return false;
        const auto dot=filename.rfind(L'.');
        for (const auto *ext : {L".exe",L".com",L".bat",L".cmd",L".lnk"})
            if (dot!=filename.npos && !_wcsicmp(filename.c_str()+dot,ext)) return false;
        const auto id=recordText(row,6);
        auto [it,added]=directories.emplace(id,L"");
        if (added) it->second=msiPayloadDirectory(installed,id);
        if (it->second.empty()) return false;
        const auto target=it->second+filename;
        WIN32_FILE_ATTRIBUTE_DATA data{};
        const int expected=MsiRecordGetInteger(row,3);
        if (expected<0 || !GetFileAttributesExW(target.c_str(),GetFileExInfoStandard,&data)
                || (data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
                || data.nFileSizeHigh || data.nFileSizeLow!=static_cast<DWORD>(expected))
            return false;
        const auto hash=hashes.find(recordText(row,1));
        if (hash!=hashes.end()) {
            MSIFILEHASHINFO info{};
            info.dwFileHashInfoSize=sizeof(info);
            if (MsiGetFileHashW(target.c_str(),0,&info)!=ERROR_SUCCESS
                    || !std::equal(hash->second.begin(),hash->second.end(),info.dwData))
                return false;
        }
        nonempty|=expected>0;
        return files.insert(target).second;
    }) && nonempty;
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
    std::map<std::wstring,bool> unselected;
    std::map<std::wstring,INSTALLSTATE> states;
    if (!rows(L"SELECT `Feature_`,`Component_` FROM `FeatureComponents`",[&](MSIHANDLE row) {
        const auto feature=recordText(row,1),component=recordText(row,2);
        if (feature.empty() || component.empty()) return false;
        if (!states.count(feature))
            states[feature]=MsiQueryFeatureStateW(product.c_str(),feature.c_str());
        const bool absent=states[feature]==INSTALLSTATE_ABSENT;
        auto [it,added]=unselected.emplace(component,absent);
        if (!added) it->second=it->second && absent;
        return true;
    })) return 1;
    // Optional features may declare a shortcut even when the feature was not installed.
    // Components in unknown selection states cannot establish that a declared entry is disabled.
    for (const auto *table : {L"Shortcut",L"ServiceInstall"}) {
        if (MsiDatabaseIsTablePersistentW(database,table)!=MSICONDITION_TRUE) continue;
        const auto query=std::wstring(L"SELECT `Component_` FROM `")+table+L"`";
        if (!rows(query.c_str(),[&](MSIHANDLE row) {
            const auto feature=unselected.find(recordText(row,1));
            return feature!=unselected.end() && feature->second;
        })) return 1;
    }
    std::set<std::wstring> files;
    bool completePayload=true;
    unsigned verifiedFiles=0;
    const auto sql=L"SELECT `File`.`File`,`File`.`FileName`,`File`.`FileSize`,`Component`.`ComponentId`,"
                   L"`Component`.`KeyPath`,`File`.`Component_`,`Component`.`Condition`,`Component`.`Attributes` FROM `File`,`Component` WHERE `File`.`Component_`=`Component`.`Component`";
    if (!rows(sql,[&](MSIHANDLE row) {
        auto filename=recordText(row,2);
        const auto bar=filename.find(L'|');
        if (bar!=filename.npos) filename.erase(0,bar+1);
        const auto dot=filename.rfind(L'.');
        const auto extension=dot==filename.npos?L"":filename.c_str()+dot;
        const auto guid=recordText(row,4);
        wchar_t path[4096]{};
        DWORD length=std::size(path);
        const bool local=!guid.empty() && MsiGetComponentPathW(product.c_str(),guid.c_str(),path,&length)==INSTALLSTATE_LOCAL;
        for (const auto *runnable : {L".exe",L".com",L".bat",L".cmd",L".lnk"})
            if (!_wcsicmp(extension,runnable)) {
                // A disabled directory-key component can resolve to C:\ even though its EXE was never installed.
                if (unselected[recordText(row,6)]) return true;
                if (!local) return false;
                const auto condition=recordText(row,7);
                if (!recordText(row,5).empty() || (condition!=L"FALSE" && condition!=L"0")
                        || _wcsnicmp(path,L"C:\\",3)!=0 || filename.find_first_of(L"/\\:")!=filename.npos)
                    return false;
                const auto attributes=GetFileAttributesW(path);
                if (attributes==INVALID_FILE_ATTRIBUTES || !(attributes&FILE_ATTRIBUTE_DIRECTORY)
                        || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))
                    return false;
                const auto target=std::wstring(path)+L"\\"+filename;
                return GetFileAttributesW(target.c_str())==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND;
            }
        if (!local) {
            if (!unselected[recordText(row,6)]) completePayload=false;
            return true;
        }
        const auto key=recordText(row,5);
        const bool keyFile=recordText(row,1)==key;
        const int componentAttributes=MsiRecordGetInteger(row,8);
        const auto leaf=std::wcsrchr(path,L'\\');
        if (!leaf || length<4 || _wcsnicmp(path,L"C:\\",3)!=0 || filename.empty()
                || filename==L"." || filename==L".." || filename.find_first_of(L"/\\:")!=filename.npos
                || key.empty() || componentAttributes<0 || (componentAttributes & (4|32))) {
            completePayload=false;
            return !keyFile;
        }
        // All file rows of a file-keyed MSI component share the key file's directory.
        const auto target=std::wstring(path,static_cast<size_t>(leaf-path+1))+filename;
        WIN32_FILE_ATTRIBUTE_DATA data{};
        const int expected=MsiRecordGetInteger(row,3);
        if ((keyFile && _wcsicmp(leaf+1,filename.c_str())) || expected<0
                || !GetFileAttributesExW(target.c_str(),GetFileExInfoStandard,&data)
                || (data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
                || data.nFileSizeHigh || data.nFileSizeLow!=static_cast<DWORD>(expected)) {
            completePayload=false;
            return !keyFile;
        }
        ++verifiedFiles;
        if (keyFile && expected>0) files.insert(target);
        return true;
    }))
        return 1;
    const auto keyFiles=static_cast<unsigned>(files.size());
    if (files.empty()) {
        if (!registryKeyedPayload(database,product,rows,files)) return 1;
        verifiedFiles=static_cast<unsigned>(files.size());
        completePayload=true;
    }
    std::printf("{\"mode\":\"component_registry\",\"declared_entry_scan\":true,\"verified_key_files\":%u,",keyFiles);
    if (!keyFiles) std::printf("\"verified_registry_files\":%u,",verifiedFiles);
    std::printf("\"product_code\":");
    jsonText(product);
    if (completePayload && verifiedFiles)
        std::printf(",\"verified_payload_files\":%u",verifiedFiles);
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

static int productDescriptions(int argc,wchar_t **argv)
{
    std::putchar('[');
    for (int i=2;i<argc;++i) {
        if (i>2) std::putchar(',');
        DWORD handle=0;
        DWORD size=GetFileVersionInfoSizeW(argv[i],&handle);
        std::wstring description;
        if (size && size<=1024*1024) {
            std::vector<BYTE> data(size);
            WORD *translation=nullptr;
            UINT bytes=0;
            if (GetFileVersionInfoW(argv[i],0,size,data.data())
                    && VerQueryValueW(data.data(),L"\\VarFileInfo\\Translation",reinterpret_cast<void **>(&translation),&bytes)
                    && bytes>=2*sizeof(WORD)) {
                wchar_t key[64];
                swprintf(key,64,L"\\StringFileInfo\\%04x%04x\\FileDescription",translation[0],translation[1]);
                wchar_t *value=nullptr;
                UINT length=0;
                if (VerQueryValueW(data.data(),key,reinterpret_cast<void **>(&value),&length) && length>0 && length<=256)
                    description.assign(value,wcsnlen(value,length));
            }
        }
        jsonText(description);
    }
    std::puts("]");
    return 0;
}

struct FirstRunDialog { const wchar_t *entry; bool trialNotice; bool advanced=false; };

static bool prefixedTrialNotice(const std::wstring &caption)
{
    constexpr std::wstring_view prefix=L"Trial Version - ";
    return caption.size()>prefix.size() && !_wcsnicmp(caption.c_str(),prefix.data(),prefix.size());
}

struct TrialNoticeButtons {
    HWND next=nullptr;
    bool purchase=false;
    bool licenseKey=false;
    bool ambiguous=false;
};

static bool trialPurchaseLabel(const std::wstring &caption)
{
    if (caption==L"buy now") return true;
    constexpr std::wstring_view prefix=L"buy now (";
    if (caption.size()<=prefix.size()+2 || caption.size()>32
            || caption.compare(0,prefix.size(),prefix)!=0 || caption.back()!=L')')
        return false;
    const std::wstring_view price(caption.data()+prefix.size(),caption.size()-prefix.size()-1);
    return std::wstring_view(L"$€£¥").find(price.front())!=std::wstring_view::npos
        && std::iswdigit(price[1]) && std::all_of(price.begin()+1,price.end(),[](wchar_t c) {
            return std::iswdigit(c) || c==L'.' || c==L',' || c==L' ';
        });
}

static BOOL CALLBACK findTrialNoticeButtons(HWND control,LPARAM argument)
{
    if (!IsWindowVisible(control)) return TRUE;
    auto &buttons=*reinterpret_cast<TrialNoticeButtons *>(argument);
    wchar_t kind[32]{};
    GetClassNameW(control,kind,std::size(kind));
    const auto style=GetWindowLongPtrW(control,GWL_STYLE);
    if (_wcsicmp(kind,L"Button") && _wcsicmp(kind,L"TButton")) {
        buttons.ambiguous|=(style&WS_TABSTOP)!=0;
        return TRUE;
    }
    const auto caption=buttonLabel(labelText(control));
    if (caption==L"continue" && IsWindowEnabled(control) && !buttons.next
            && ((style&BS_TYPEMASK)==BS_PUSHBUTTON || (style&BS_TYPEMASK)==BS_DEFPUSHBUTTON))
        buttons.next=control;
    else if (trialPurchaseLabel(caption) && !buttons.purchase)
        buttons.purchase=true;
    else if (caption==L"enter license key" && !buttons.licenseKey)
        buttons.licenseKey=true;
    else
        buttons.ambiguous=true;
    return TRUE;
}

static bool trialNoticeDismissed(HWND window)
{
    for (unsigned attempt=0;attempt<8 && IsWindowVisible(window);++attempt) Sleep(50);
    return !IsWindowVisible(window);
}

static BOOL CALLBACK advanceFirstRun(HWND window,LPARAM param)
{
    auto &dialog=*reinterpret_cast<FirstRunDialog *>(param);
    wchar_t title[80]={};
    if (!IsWindowVisible(window) || !IsWindowEnabled(window) || !GetWindowTextW(window,title,80)

            || (GetWindowLongPtrW(window,GWL_STYLE)&WS_MAXIMIZEBOX))
        return TRUE;
    const std::wstring label=title;
    const bool explicitContinue=dialog.trialNotice && prefixedTrialNotice(label);
    if (dialog.trialNotice) {
        constexpr std::wstring_view suffix=L" - Free Trial";
        RECT rect{};
        if ((!explicitContinue && (label.size()<=suffix.size() || _wcsicmp(label.c_str()+label.size()-suffix.size(),suffix.data())))
                || GetMenu(window) || !GetWindowRect(window,&rect) || rect.right-rect.left>640 || rect.bottom-rect.top>500)
            return TRUE;
    } else if (_wcsicmp(title,L"Language") && _wcsicmp(title,L"Select language") && wcscmp(title,L"选择语言")) {
        return TRUE;
    }
    DWORD pid=0,size=MAX_PATH;
    GetWindowThreadProcessId(window,&pid);
    auto process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process) return TRUE;
    wchar_t name[MAX_PATH]={};
    const bool owned=QueryFullProcessImageNameW(process,0,name,&size) && !_wcsicmp(name,dialog.entry);
    CloseHandle(process);
    if (!owned) return TRUE;
    if (explicitContinue) {
        const auto owner=GetWindow(window,GW_OWNER);
        DWORD ownerPid=0;
        if (!owner || !IsWindowVisible(owner) || IsWindowEnabled(owner)
                || !GetWindowThreadProcessId(owner,&ownerPid) || ownerPid!=pid)
            return TRUE;
        TrialNoticeButtons buttons;
        EnumChildWindows(window,findTrialNoticeButtons,reinterpret_cast<LPARAM>(&buttons));
        if (buttons.ambiguous || !buttons.next || !buttons.purchase || !buttons.licenseKey) return TRUE;
        DWORD_PTR reply=0;
        SendMessageTimeoutW(buttons.next,BM_CLICK,0,0,SMTO_ABORTIFHUNG,600,&reply);
        dialog.advanced=trialNoticeDismissed(window);
        if (!dialog.advanced && GetAncestor(buttons.next,GA_ROOT)==window && IsWindowEnabled(buttons.next)) {
            RECT area{};
            if (GetClientRect(buttons.next,&area) && area.right>0 && area.bottom>0
                    && clickVisualButton(buttons.next,{area.right/2,area.bottom/2}))
                dialog.advanced=trialNoticeDismissed(window);
        }
        return !dialog.advanced;
    }
    if (PostMessageW(window,WM_KEYDOWN,VK_RETURN,0x001c0001)) {
        PostMessageW(window,WM_KEYUP,VK_RETURN,0xc01c0001);
        dialog.advanced=true;
    }
    return FALSE;
}

struct DataDialogSearch {
    const wchar_t *entry;
    DWORD process=0;
    bool picker=false;
    HWND window=nullptr;
    unsigned matches=0;
};

static BOOL CALLBACK findDataDialog(HWND window,LPARAM argument)
{
    auto &search=*reinterpret_cast<DataDialogSearch *>(argument);
    wchar_t name[32]{};
    if (!IsWindowVisible(window) || !IsWindowEnabled(window) || !GetClassNameW(window,name,32)
            || _wcsicmp(name,L"#32770"))
        return TRUE;
    const auto title=text(window);
    const auto recognized=search.picker
        ?!_wcsicmp(title.c_str(),L"Open") || !_wcsicmp(title.c_str(),L"Locate data file")
        :!_wcsicmp(title.c_str(),L"Unable to locate data");
    if (!recognized) return TRUE;
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    if ((search.process && search.process!=pid) || _wcsicmp(processImagePath(pid).c_str(),search.entry))
        return TRUE;
    search.window=window;
    search.process=pid;
    ++search.matches;
    return TRUE;
}

struct DataRequest { std::wstring filename; bool requested=false; };

static BOOL CALLBACK requestedDataFile(HWND control,LPARAM argument)
{
    auto &request=*reinterpret_cast<DataRequest *>(argument);
    wchar_t kind[32]{};
    if (!IsWindowVisible(control) || !GetClassNameW(control,kind,32) || _wcsicmp(kind,L"Static"))
        return TRUE;
    const auto message=labelText(control);
    if (contains(message,{L"unable to locate data file"}) && contains(message,{request.filename.c_str()})) {
        request.requested=true;
        return FALSE;
    }
    return TRUE;
}

struct FilenameEdit { HWND edit=nullptr; unsigned matches=0; };

static BOOL CALLBACK findFilenameEdit(HWND control,LPARAM argument)
{
    auto &result=*reinterpret_cast<FilenameEdit *>(argument);
    wchar_t kind[32]{};
    if (!IsWindowVisible(control) || !IsWindowEnabled(control) || !GetClassNameW(control,kind,32)
            || _wcsicmp(kind,L"Edit"))
        return TRUE;
    const auto parent=GetParent(control);
    if (GetDlgCtrlID(control)==edt1 || GetDlgCtrlID(parent)==cmb13 || GetDlgCtrlID(GetParent(parent))==cmb13) {
        result.edit=control;
        ++result.matches;
    }
    return TRUE;
}

static bool confirmDialog(HWND window)
{
    const auto ok=GetDlgItem(window,IDOK);
    return ok && IsWindowVisible(ok) && IsWindowEnabled(ok)
        && PostMessageW(window,WM_COMMAND,MAKEWPARAM(IDOK,BN_CLICKED),reinterpret_cast<LPARAM>(ok));
}

static int selectBundledStartupData(const wchar_t *entry,const wchar_t *data)
{
    const std::wstring image(entry), file(data);
    const auto separator=file.find_last_of(L'\\');
    if (separator==file.npos || _wcsicmp(image.substr(0,image.find_last_of(L'\\')).c_str(),file.substr(0,separator).c_str()))
        return 2;
    const auto attributes=GetFileAttributesW(data);
    if (attributes==INVALID_FILE_ATTRIBUTES || (attributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))
        return 2;
    DataDialogSearch warning{entry};
    EnumWindows(findDataDialog,reinterpret_cast<LPARAM>(&warning));
    if (warning.matches!=1) return 1;
    DataRequest request{buttonLabel(file.substr(separator+1))};
    EnumChildWindows(warning.window,requestedDataFile,reinterpret_cast<LPARAM>(&request));
    if (!request.requested || !confirmDialog(warning.window)) return 1;
    for (int attempt=0;attempt<20;++attempt) {
        Sleep(200);
        DataDialogSearch picker{entry,warning.process,true};
        EnumWindows(findDataDialog,reinterpret_cast<LPARAM>(&picker));
        if (!picker.matches) continue;
        if (picker.matches!=1) return 1;
        FilenameEdit filename;
        EnumChildWindows(picker.window,findFilenameEdit,reinterpret_cast<LPARAM>(&filename));
        if (filename.matches!=1) return 1;
        DWORD_PTR written=0;
        if (!SendMessageTimeoutW(filename.edit,WM_SETTEXT,0,reinterpret_cast<LPARAM>(data),SMTO_ABORTIFHUNG,1000,&written)
                || _wcsicmp(labelText(filename.edit).c_str(),data))
            return 1;
        return confirmDialog(picker.window)?0:1;
    }
    return 1;
}

static BOOL CALLBACK openWineCrashDetails(HWND window,LPARAM found)
{
    // WineDbg 11.x uses command 201 for Show Details in its crash dialog.
    constexpr int details=201;
    if (!IsWindowVisible(window))
        return TRUE;
    const auto button=GetDlgItem(window,details);
    wchar_t cls[40]={};
    if (!button || !GetClassNameW(button,cls,40) || _wcsicmp(cls,L"Button"))
        return TRUE;
    DWORD pid=0;
    GetWindowThreadProcessId(window,&pid);
    const auto process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process)
        return TRUE;
    wchar_t name[MAX_PATH]={}, system[MAX_PATH]={};
    DWORD size=MAX_PATH;
    const bool debugger=GetSystemDirectoryW(system,MAX_PATH) && QueryFullProcessImageNameW(process,0,name,&size)
            && !_wcsicmp(name,(std::wstring(system)+L"\\winedbg.exe").c_str());
    CloseHandle(process);
    if (debugger && PostMessageW(window,WM_COMMAND,MAKEWPARAM(details,BN_CLICKED),reinterpret_cast<LPARAM>(button))) {
        *reinterpret_cast<bool *>(found)=true;
        return FALSE;
    }
    return TRUE;
}

static int javaGuiAvailability()
{
    wchar_t home[32768]{};
    const auto length=GetEnvironmentVariableW(L"JAVA_HOME",home,std::size(home));
    if (length>=std::size(home)) return 1;
    std::wstring executable;
    if (length) {
        executable=std::wstring(home,length)+L"\\bin\\javaw.exe";
    } else {
        wchar_t path[32768]{};
        const auto found=SearchPathW(nullptr,L"javaw.exe",nullptr,std::size(path),path,nullptr);
        if (!found) return GetLastError()==ERROR_FILE_NOT_FOUND?3:1;
        if (found>=std::size(path)) return 1;
        executable.assign(path,found);
    }
    DWORD type=0;
    if (GetBinaryTypeW(executable.c_str(),&type)) return 0;
    const auto error=GetLastError();
    return error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND?3:1;
}

int wmain(int argc,wchar_t **argv)
{
    if (argc==3 && !std::wcscmp(argv[1],L"--exeharbor-launcher-probe")) {
        const std::wstring nonce=argv[2];
        if (nonce.size()!=32 || nonce.find_first_not_of(L"0123456789abcdef")!=std::wstring::npos)
            return 2;
        std::printf("exeharbor-launcher:%ls\n",nonce.c_str());
        return 17;
    }
    if (argc==2 && !std::wcscmp(argv[1],L"--verify-vulkan")) return VulkanProbe::verify();
    if (argc==6 && !std::wcscmp(argv[1],L"--verify-shell")) return ShellProbe::verify(argv[2],argv[3],argv[4],argv[5]);
    if (argc==5 && !std::wcscmp(argv[1],L"--verify-shell-legacy")) return ShellProbe::verifyLegacy(argv[2],argv[3],argv[4]);
    if (argc>=2 && !std::wcscmp(argv[1],L"--verify-vfw")) return VfwProbe::verify(argc,argv);
    if (argc==4 && !std::wcscmp(argv[1],L"--registered-product")) {
        wchar_t name[1024]{};
        DWORD length=std::size(name);
        return MsiQueryProductStateW(argv[2])==INSTALLSTATE_DEFAULT
            && MsiGetProductInfoW(argv[2],INSTALLPROPERTY_INSTALLEDPRODUCTNAME,name,&length)==ERROR_SUCCESS
            && !_wcsicmp(name,argv[3])?0:1;
    }
    if (argc==3 && !std::wcscmp(argv[1],L"--registered-product-id"))
        return MsiQueryProductStateW(argv[2])==INSTALLSTATE_DEFAULT?0:1;
    if (argc==2 && !std::wcscmp(argv[1],L"--java-gui-availability"))
        return javaGuiAvailability();
    if (argc==3 && (!std::wcscmp(argv[1],L"--confirm-default-language") || !std::wcscmp(argv[1],L"--acknowledge-trial-notice"))) {
        FirstRunDialog dialog{argv[2],!std::wcscmp(argv[1],L"--acknowledge-trial-notice")};
        EnumWindows(advanceFirstRun,reinterpret_cast<LPARAM>(&dialog));
        return dialog.advanced?0:1;
    }
    if (argc==4 && !std::wcscmp(argv[1],L"--select-bundled-startup-data"))
        return selectBundledStartupData(argv[2],argv[3]);
    if (argc==2 && !std::wcscmp(argv[1],L"--control-panel-commands")) {
        controlPanelCommands();
        return 0;
    }
    if (argc==2 && !std::wcscmp(argv[1],L"--installed-product-registrations")) {
        std::printf("{\"status\":\"ok\"");
        registrations();
        std::puts("}");
        return 0;
    }
    if (argc>=4 && argc<=18 && !std::wcscmp(argv[1],L"--product-descriptions"))
        return productDescriptions(argc,argv);
    if (argc==2 && !std::wcscmp(argv[1],L"--wine-crash-details")) {
        bool found=false;
        EnumWindows(openWineCrashDetails,reinterpret_cast<LPARAM>(&found));
        return found?0:1;
    }
    if (argc>=3 && !std::wcscmp(argv[1],L"--run-msi-with-license")) return runSetup(argc,argv,true,true);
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
    if (argc>=7 && std::wcscmp(argv[1],L"--run-inno-offline")==0)
        return runSetup(argc,argv,false,false,false,true);
    if (argc>=4 && std::wcscmp(argv[1],L"--run-nsis-destination")==0)
        return runSetup(argc,argv,false,false,true);
    if (argc==3 && std::wcscmp(argv[1],L"--msi-desktop-entries")==0)
        return msiDesktopEntries(argv[2]);
    if (argc>=3 && argc<=34 && !std::wcscmp(argv[1],L"--registered-run-entries")) {
        std::putchar('[');
        bool first=true;
        for (int i=2;i<argc;++i) {
            if (!registeredBackgroundEntry(argv[i])) continue;
            std::printf("%s%d",first?"":",",i-2);
            first=false;
        }
        std::puts("]");
        return 0;
    }
    if (argc==3 && std::wcscmp(argv[1],L"--msi-summary")==0)
        return msiSummary(argv[2]);
    if (argc==4 && std::wcscmp(argv[1],L"--msi-webview-bootstrap")==0)
        return msiWebViewBootstrap(argv[2],argv[3]);
    if (argc==3 && std::wcscmp(argv[1],L"--msi-launch-conditions")==0)
        return msiLaunchConditions(argv[2]);
    if (argc==10 && !std::wcscmp(argv[1],L"--advance-reviewed-startup-guide")) {
        ReviewedVisualWizard profile;
        if (!parseVisualWizard(argv+3,profile)) return 2;
        return advanceReviewedGuide(argv[2],profile);
    }
    if (argc==10 && (!std::wcscmp(argv[1],L"--drive-reviewed-visual-wizard")
                     || !std::wcscmp(argv[1],L"--drive-reviewed-visual-wizard-with-license"))) {
        ReviewedVisualWizard profile;
        if (!parseVisualWizard(argv+3,profile)) return 2;
        const bool license=!std::wcscmp(argv[1],L"--drive-reviewed-visual-wizard-with-license");
        return driveInstaller(argv[2],false,license,L"",L"",false,&profile);
    }
    if (argc>=3 && argc<=5 && (std::wcscmp(argv[1],L"--drive-wizard")==0 || std::wcscmp(argv[1],L"--drive-wizard-with-license")==0)) {
        const bool msi=argc>=4 && !std::wcscmp(argv[3],L"--msi");
        const bool directory=argc==5 && !std::wcscmp(argv[3],L"--inno-directory");
        const bool extract=argc==5 && !std::wcscmp(argv[3],L"--extract-directory");
        if (argc>=4 && !msi && !directory && !extract) return 2;
        return driveInstaller(argv[2],msi,!std::wcscmp(argv[1],L"--drive-wizard-with-license"),
                             msi && argc==5?argv[4]:L"",(directory || extract)?argv[4]:L"",extract);
    }
    const bool serviceOnly=argc==3 && !std::wcscmp(argv[2],L"--verify-service");
    if (argc==3 && (serviceOnly || !std::wcscmp(argv[2],L"--background") || !std::wcscmp(argv[2],L"--launch-background"))) {
        const bool run=!serviceOnly && activeBackgroundEntry(argv[1]);
        const int tray=(serviceOnly || run)?-1:registeredTrayIcon(argv[1]);
        ServiceAttempt attempt;
        const auto service=(run || tray>=0)?std::wstring{}:runningOwnService(argv[1],serviceOnly || !std::wcscmp(argv[2],L"--launch-background"),attempt);
        std::printf("{\"registered_process\":%s,\"registration\":",run || tray>=0 || !service.empty()?"true":"false");
        jsonText(run?L"run":tray>=0?L"tray":service.empty()?L"":L"service");
        if (tray>=0)
            std::printf(",\"icon_id\":%d",tray);
        std::printf(",\"service\":");
        jsonText(service.empty()?attempt.name:service);
        if (!run && service.empty() && !attempt.name.empty())
            std::printf(",\"reason\":\"service_not_running\",\"service_state\":%lu,\"service_exit\":%lu",attempt.state,attempt.exitCode);
        std::puts("}");
        return 0;
    }
    const bool uniqueJava=argc>=3 && !std::wcscmp(argv[2],L"--unique-java-image");
    const int option=uniqueJava?3:2;
    if (argc!=option && (argc!=option+1 || std::wcscmp(argv[option],L"--native")!=0))
        return 2;
    IUIAutomation *automation=nullptr;
    const auto com=argc==option?CoInitializeEx(nullptr,COINIT_MULTITHREADED):E_FAIL;
    if (SUCCEEDED(com))
        CoCreateInstance(__uuidof(CUIAutomation),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&automation));
    Search search{argv[1],automation};
    std::printf("{\"windows\":[");
    search.requiredPid=uniqueJava?uniqueJavaProcess(argv[1]):0;
    if (!uniqueJava || search.requiredPid) EnumWindows(inspectWindow,reinterpret_cast<LPARAM>(&search));
    std::putchar(']');
    registrations();
    std::printf("}\n");
    if (automation)
        automation->Release();
    if (SUCCEEDED(com))
        CoUninitialize();
    return 0;
}
