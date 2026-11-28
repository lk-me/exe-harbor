Unicode true
Name "ExeHarbor P0"
!ifndef OUTPUT
!define OUTPUT "安装 P0 Setup.exe"
!endif
OutFile "${OUTPUT}"
RequestExecutionLevel user

Section
    SetOutPath "$PROGRAMFILES\ExeHarbor P0"
    File /oname=HarborSample.exe "payload.exe"
    WriteRegStr HKCU "Software\ExeHarborP0" "Installed" "yes"
!ifdef FAIL
    SetErrorLevel 17
    Quit
!endif
SectionEnd
