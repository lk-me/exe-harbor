#pragma once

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
