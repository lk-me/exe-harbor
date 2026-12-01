Unicode true
Name "ExeHarbor P0"
!ifndef OUTPUT
!define OUTPUT "安装 P0 Setup.exe"
!endif
OutFile "${OUTPUT}"
RequestExecutionLevel user

!ifdef WIZARD
    !include MUI2.nsh
    !include nsDialogs.nsh
    !insertmacro MUI_PAGE_WELCOME
    Page custom ShowReview
    !insertmacro MUI_PAGE_INSTFILES
    !insertmacro MUI_PAGE_FINISH
    !insertmacro MUI_LANGUAGE "English"

    Function ShowReview
        nsDialogs::Create 1018
        Pop $0
        ${NSD_CreateLabel} 0 0 100% 16u "Ready to install the fixture"
        Pop $0
!ifdef WIZARD_OPTIONS
        ${NSD_CreateCheckbox} 0 20u 100% 16u "Choose an installation option"
        Pop $0
!endif
        nsDialogs::Show
    FunctionEnd
!endif

Section
!ifdef ONLY_WIN10
    ReadRegStr $0 HKCU "Software\Wine" "Version"
    StrCmp $0 "win10" compatible
    SetErrorLevel 17
    Quit
    compatible:
!endif
!ifdef SILENT_ABORT
    IfSilent 0 interactive
    SetErrorLevel 2
    Quit
    interactive:
!endif
!ifdef WOW64
    IfFileExists "$WINDIR\syswow64\kernel32.dll" 0 done
    SetOutPath "$LOCALAPPDATA\ExeHarbor P0"
!else
    SetOutPath "$PROGRAMFILES\ExeHarbor P0"
!endif
    File /oname=HarborSample.exe "payload.exe"
    WriteRegStr HKCU "Software\ExeHarborP0" "Installed" "yes"
!ifdef REGISTER_APP
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ExeHarborP0" "DisplayName" "ExeHarbor regression fixture"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ExeHarborP0" "UninstallString" "$INSTDIR\uninstall.exe"
!endif
!ifdef FAIL
    SetErrorLevel 17
    Quit
!endif
!ifdef WOW64
    done:
!endif
SectionEnd
