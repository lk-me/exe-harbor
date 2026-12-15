#pragma once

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
