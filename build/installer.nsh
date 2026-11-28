; Created by anvex2012
; Windows installer (NSIS, electron-builder): on uninstall also removes the "gauntler" terminal command
; (%LOCALAPPDATA%\Gauntler\bin\gauntler.cmd and its PATH entry). Kept on updates: the new version reuses it.
!macro customUnInstall
  ${ifNot} ${isUpdated}
    System::Call 'Kernel32::SetEnvironmentVariable(t "ELECTRON_RUN_AS_NODE", t "1")i'
    nsExec::Exec '"$INSTDIR\Gauntler.exe" "$INSTDIR\resources\app\cli\gauntler.js" uninstall-command'
    System::Call 'Kernel32::SetEnvironmentVariable(t "ELECTRON_RUN_AS_NODE", i 0)i'
  ${endIf}
!macroend
