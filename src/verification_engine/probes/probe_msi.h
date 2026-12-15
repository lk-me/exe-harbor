#pragma once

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
