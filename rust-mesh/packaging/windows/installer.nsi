; Installeur natif Windows pour rust-mesh (NSIS 3, compilable sous Linux via makensis).
; Invoqué en CI :
;   makensis -DVERSION=0.10.6 -DSRC_DIR=rust-mesh-v0.10.6-windows-x86_64 \
;            -DOUT_FILE=out/rust-mesh-v0.10.6-windows-x86_64-setup.exe \
;            -DICON_FILE=icon.ico rust-mesh/packaging/windows/installer.nsi

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "0.16.7"
!endif
!ifndef SRC_DIR
  !define SRC_DIR "."
!endif
!ifndef OUT_FILE
  !define OUT_FILE "rust-mesh-${VERSION}-windows-x86_64-setup.exe"
!endif

Name "MVM (Mortier VPN Mesh) ${VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\RustMesh"
InstallDirRegKey HKLM "Software\RustMesh" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifdef ICON_FILE
  !define MUI_ICON "${ICON_FILE}"
  !define MUI_UNICON "${ICON_FILE}"
!endif

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\mesh-tray.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Lancer MVM dans la zone de notification"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "French"
!insertmacro MUI_LANGUAGE "English"

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustMesh"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Rust Mesh nécessite Windows 64 bits (x86_64)."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "Rust Mesh (service + CLI + tray)" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"

  ; Arrêt propre d'une installation précédente éventuelle
  nsExec::ExecToLog 'sc.exe stop RustMesh'
  nsExec::ExecToLog 'taskkill /F /IM mesh-tray.exe'
  nsExec::ExecToLog 'taskkill /F /IM mesh-admin-gui.exe'
  Sleep 800
  IfFileExists "$INSTDIR\mesh-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\mesh-service.exe" uninstall'

  ; Copie des binaires et de wintun.dll
  File "${SRC_DIR}\mesh.exe"
  File "${SRC_DIR}\mesh-service.exe"
  File "${SRC_DIR}\mesh-tray.exe"
  File "${SRC_DIR}\mesh-admin-gui.exe"
  File "${SRC_DIR}\wintun.dll"
  File "/nonfatal" "${SRC_DIR}\LICENSE.txt"
  File "/nonfatal" "${SRC_DIR}\THIRD-PARTY-NOTICES.txt"
  !ifdef ICON_FILE
    File "/oname=icon.ico" "${ICON_FILE}"
  !endif

  ; Enregistrement et démarrage du service Windows RustMesh
  ; Politique MDM optionnelle en installation silencieuse (/S /NETWORK=... /ANCHOR=... /ROLE=endpoint [/UNATTENDED=false])
  Var /GLOBAL MdmParams
  Var /GLOBAL MdmNetwork
  Var /GLOBAL MdmAnchor
  Var /GLOBAL MdmRole
  Var /GLOBAL MdmUnattended
  ${GetParameters} $MdmParams
  ${GetOptions} $MdmParams "/NETWORK=" $MdmNetwork
  ${GetOptions} $MdmParams "/ANCHOR=" $MdmAnchor
  ${GetOptions} $MdmParams "/ROLE=" $MdmRole
  ${GetOptions} $MdmParams "/UNATTENDED=" $MdmUnattended
  ${If} $MdmRole == ""
    StrCpy $MdmRole "endpoint"
  ${EndIf}
  ${If} $MdmUnattended != "true"
    StrCpy $MdmUnattended "false"
  ${EndIf}
  ${If} $MdmNetwork != ""
  ${AndIf} $MdmAnchor != ""
    SetShellVarContext all
    CreateDirectory "$APPDATA\RustMesh"
    FileOpen $0 "$APPDATA\RustMesh\mdm-policy.toml" w
    FileWrite $0 '# Politique MDM générée automatiquement (lecture seule utilisateur)$\r$\n'
    FileWrite $0 'locked_network = "$MdmNetwork"$\r$\n'
    FileWrite $0 'locked_anchor = "$MdmAnchor"$\r$\n'
    FileWrite $0 'forced_role = "$MdmRole"$\r$\n'
    FileWrite $0 'unattended = $MdmUnattended$\r$\n'
    FileClose $0
    ; ACL strictes : SYSTEM (*S-1-5-18) + Administrators (*S-1-5-32-544) uniquement (indépendant de la langue Windows)
    nsExec::ExecToLog 'icacls.exe "$APPDATA\RustMesh\mdm-policy.toml" /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)"'
  ${EndIf}

  nsExec::ExecToLog '"$INSTDIR\mesh-service.exe" install'
  nsExec::ExecToLog 'sc.exe start RustMesh'

  ; Lancement automatique de l'icône tray à l'ouverture de session
  WriteRegStr HKLM "${RUN_KEY}" "RustMeshTray" '"$INSTDIR\mesh-tray.exe"'

  ; Ajout de $INSTDIR au PATH machine (idempotent via PowerShell natif)
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$p = [Environment]::GetEnvironmentVariable(\"Path\", \"Machine\"); if (($p -split \";\") -notcontains \"$INSTDIR\") { [Environment]::SetEnvironmentVariable(\"Path\", \"$p;$INSTDIR\", \"Machine\") }"'

  ; Raccourcis Menu Démarrer
  CreateDirectory "$SMPROGRAMS\Rust Mesh"
  CreateShortcut "$SMPROGRAMS\Rust Mesh\Rust Mesh.lnk" "$INSTDIR\mesh-tray.exe" "" "$INSTDIR\icon.ico" 0
  CreateShortcut "$SMPROGRAMS\Rust Mesh\Désinstaller Rust Mesh.lnk" "$INSTDIR\uninstall.exe"

  ; Entrée Ajout / Suppression de programmes
  WriteRegStr HKLM "Software\RustMesh" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "Rust Mesh"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "mortier.live"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "https://vpn.mortier.live"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
  SetRegView 64

  nsExec::ExecToLog 'sc.exe stop RustMesh'
  nsExec::ExecToLog 'taskkill /F /IM mesh-tray.exe'
  Sleep 800
  IfFileExists "$INSTDIR\mesh-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\mesh-service.exe" uninstall'

  DeleteRegValue HKLM "${RUN_KEY}" "RustMeshTray"
  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\RustMesh"

  ; Retrait du PATH machine
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$p = ([Environment]::GetEnvironmentVariable(\"Path\", \"Machine\") -split \";\" | Where-Object { $_ -and $_ -ne \"$INSTDIR\" }) -join \";\"; [Environment]::SetEnvironmentVariable(\"Path\", $p, \"Machine\")"'

  Delete "$SMPROGRAMS\Rust Mesh\Rust Mesh.lnk"
  Delete "$SMPROGRAMS\Rust Mesh\Désinstaller Rust Mesh.lnk"
  RMDir "$SMPROGRAMS\Rust Mesh"

  Delete "$INSTDIR\mesh.exe"
  Delete "$INSTDIR\mesh-service.exe"
  Delete "$INSTDIR\mesh-tray.exe"
  Delete "$INSTDIR\mesh-admin-gui.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
