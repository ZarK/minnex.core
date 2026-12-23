; The NSIS hooks of every Minnex desktop app:
; 1. Per-user installation without an "Anyone who uses this computer / Only for me" page,
;    defaulting to the zero-space folder %LOCALAPPDATA%\Minnex\Programs\<Folder>\
;    (unless upgrading an existing install in HKCU or overridden with /D=), while keeping
;    that folder intact across the directory page and instFilesPre.
; 2. Graceful recovery when a stale HKCU UninstallString points to an uninstaller whose
;    folder was already deleted from disk.
; 3. Shared services hooks (when resources\services\services.json is bundled):
;    - Install: copies the services into %LOCALAPPDATA%\Minnex\Services (or MINNEX_SERVICES_DIR)
;      and registers this app as a client. A failure never blocks installation.
;    - Uninstall: removes this app as a client (except during --updated). Only the services folder
;      is touched, never ~/Minnex or the pack store.

!macro minnexApplyDefaultInstDir
  ${if} $perUserInstallationFolder == ""
    !insertmacro GetDParameter $R0
    ${If} $R0 == ""
      !ifdef MINNEX_INSTALL_FOLDER
        StrCpy $INSTDIR "$LOCALAPPDATA\Minnex\Programs\${MINNEX_INSTALL_FOLDER}"
      !else
        StrCpy $INSTDIR "$LOCALAPPDATA\Minnex\Programs\${APP_FILENAME}"
      !endif
    ${EndIf}
  ${endIf}
!macroend

!macro customInit
  !insertmacro minnexApplyDefaultInstDir
!macroend

!macro customInstallMode
  !ifndef BUILD_UNINSTALLER
    StrCpy $hasPerMachineInstallation "0"
    StrCpy $hasPerUserInstallation "1"
    !insertmacro setInstallModePerUser
    !insertmacro minnexApplyDefaultInstDir
    Abort
  !else
    StrCpy $isForceCurrentInstall "1"
  !endif
!macroend

!macro customPageAfterChangeDir
  !ifdef allowToChangeInstallationDirectory
    Function minnexInstFilesPre
      !ifdef MINNEX_INSTALL_FOLDER
        StrLen $1 "\${MINNEX_INSTALL_FOLDER}"
        StrCpy $0 $INSTDIR "" -$1
        StrLen $2 "\${MINNEX_INSTALL_FOLDER}\"
        StrCpy $3 $INSTDIR "" -$2
        ${If} $0 != "\${MINNEX_INSTALL_FOLDER}"
        ${AndIf} $3 != "\${MINNEX_INSTALL_FOLDER}\"
          Call instFilesPre
        ${EndIf}
      !else
        Call instFilesPre
      !endif
    FunctionEnd

    !ifdef MUI_PAGE_CUSTOMFUNCTION_PRE
      !undef MUI_PAGE_CUSTOMFUNCTION_PRE
    !endif
    !define MUI_PAGE_CUSTOMFUNCTION_PRE minnexInstFilesPre
  !endif
!macroend

!macro customUnInstallCheck
  Push $R1
  Push $R2
  StrCpy $R2 0
  IfErrors 0 +2
    StrCpy $R2 1
  ReadRegStr $R1 SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" UninstallString
  !ifdef UNINSTALL_REGISTRY_KEY_2
    ${If} $R1 == ""
      ReadRegStr $R1 SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY_2}" UninstallString
    ${EndIf}
  !endif
  ${If} $R1 != ""
    !insertmacro GetInQuotes $R1 "$R1"
  ${EndIf}
  ClearErrors
  ${If} $R1 != ""
  ${AndIfNot} ${FileExists} "$R1"
    DetailPrint "Previous uninstaller at $R1 is already gone; continuing clean install."
  ${ElseIf} $R2 == 1
    DetailPrint "Uninstall was not successful. Not able to launch uninstaller!"
  ${ElseIf} $R0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(uninstallFailed): $R0" /SD IDOK
    DetailPrint "Uninstall was not successful. Uninstaller error code: $R0."
    Pop $R2
    Pop $R1
    SetErrorLevel 2
    Quit
  ${EndIf}
  Pop $R2
  Pop $R1
!macroend

!macro customInstall
  ${if} ${FileExists} "$INSTDIR\resources\services\services.json"
    DetailPrint "Installing the shared Minnex services..."
    ExecWait '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --minnex-services=install' $0
    ${if} $0 != 0
      DetailPrint "The shared Minnex services were not installed (exit code $0); the app installs them at its next start."
    ${endIf}
  ${endIf}
!macroend

!macro customUnInstall
  ${ifNot} ${isUpdated}
    ${if} ${FileExists} "$INSTDIR\resources\services\services.json"
      DetailPrint "Removing this app from the shared Minnex services..."
      ExecWait '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" --minnex-services=uninstall' $0
      ${if} $0 != 0
        DetailPrint "The shared Minnex services could not be updated (exit code $0)."
      ${endIf}
    ${endIf}
  ${endIf}
!macroend
