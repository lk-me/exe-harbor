#pragma once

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
