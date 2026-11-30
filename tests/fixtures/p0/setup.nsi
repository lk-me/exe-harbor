Unicode true
Name "ExeHarbor P0"
!ifndef OUTPUT
!define OUTPUT "安装 P0 Setup.exe"
!endif
OutFile "${OUTPUT}"
RequestExecutionLevel user

Section
!ifdef WOW64
    IfFileExists "$WINDIR\syswow64\kernel32.dll" 0 done
    SetOutPath "$LOCALAPPDATA\ExeHarbor P0"
!else
    SetOutPath "$PROGRAMFILES\ExeHarbor P0"
!endif
    File /oname=HarborSample.exe "payload.exe"
    WriteRegStr HKCU "Software\ExeHarborP0" "Installed" "yes"
!ifdef FAIL
    SetErrorLevel 17
    Quit
!endif
!ifdef WOW64
    done:
!endif
SectionEnd
