; ============================================================================
; rud1-desktop NSIS post-install hooks.
;
; Creates the rud1-tap adapter during install (driver + adapter + label take
; 10-30s) so the operator's first Connect does not have to. The work lives in
; setup-tap.ps1; openvpn-installer.ts does the same at Connect when the adapter
; is missing, so nothing here is fatal.
;
; Upgrades must not touch an adapter that already works:
;   - setup-tap.ps1 exits right away when rud1-tap exists.
;   - customUnInstall is skipped when the uninstaller runs as part of an
;     upgrade (every setup runs the previous uninstaller with --updated).
; ============================================================================

; Runs a PowerShell script and leaves its exit code in $0. The NSIS stub is a
; 32-bit process: a bare "powershell.exe" resolves to the SysWOW64 one, where
; pnputil.exe does not exist. Sysnative is the 64-bit System32 seen from here.
; /TIMEOUT only cuts a script that prints nothing for that long.
!macro rud1RunPowerShell SCRIPT
  Push $1
  StrCpy $1 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  ${IfNot} ${FileExists} "$1"
    StrCpy $1 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  ${EndIf}
  nsExec::ExecToLog /TIMEOUT=300000 '"$1" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${SCRIPT}"'
  Pop $0
  Pop $1
!macroend

!macro customInstall
  ; $INSTDIR is the install root chosen by the user (e.g.
  ; C:\Program Files\rud1\). resources/bin/openvpn/{tapctl.exe,
  ; driver/tap-windows-installer.exe} were copied by electron-builder
  ; via the extraResources entry in package.json.
  SetOutPath "$INSTDIR\resources\bin\openvpn"
  DetailPrint "rud1: provisioning TAP-Windows V9 driver + rud1-tap adapter..."
  !insertmacro rud1RunPowerShell "$INSTDIR\resources\bin\openvpn\setup-tap.ps1"
  ${If} $0 == 0
    DetailPrint "rud1: TAP setup OK."
  ${Else}
    DetailPrint "rud1: TAP setup exited $0 (non-fatal; app falls back at Connect)."
  ${EndIf}
!macroend

!macro customUnInstall
  ; Remove the rud1-tap adapter on a real uninstall so the operator's
  ; "Network Connections" panel is clean. We leave the TAP-Windows V9
  ; driver itself in the driver store - other OpenVPN-based apps may
  ; rely on it, and removing it would require a reboot.
  ;
  ; electron-builder calls this hook AFTER deleting $INSTDIR, so the script
  ; and tapctl (plus the runtime DLL it links against) travel inside the
  ; uninstaller. makensis fails the build if any of the three is missing.
  ${IfNot} ${isUpdated}
    InitPluginsDir
    File "/oname=$PLUGINSDIR\teardown-tap.ps1" "${PROJECT_DIR}\resources\win32\openvpn\teardown-tap.ps1"
    File "/oname=$PLUGINSDIR\tapctl.exe" "${PROJECT_DIR}\resources\win32\openvpn\tapctl.exe"
    File "/oname=$PLUGINSDIR\vcruntime140.dll" "${PROJECT_DIR}\resources\win32\openvpn\vcruntime140.dll"
    DetailPrint "rud1: removing rud1-tap adapter..."
    !insertmacro rud1RunPowerShell "$PLUGINSDIR\teardown-tap.ps1"
  ${EndIf}
!macroend
