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

#include "probe_window.h"
#include "probe_wizard.h"
#include "probe_msi.h"

} // namespace

#include "probe_dialogs.h"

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
