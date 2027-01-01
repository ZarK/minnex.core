; The NSIS hooks of every Minnex desktop app:
; 1. Streamlined 1-step per-user installation defaulting to the zero-space folder
;    %LOCALAPPDATA%\Minnex\Programs\<Folder>\ (unless upgrading an existing install in
;    HKCU or overridden with /D=), while keeping assisted-mode directory hooks guarded
;    under allowToChangeInstallationDirectory.
; 2. Live SpiderBanner / details status updates during direct single-pass extraction and
;    setup completion (when MINNEX_FAST_EXTRACT is enabled by minnex-desktop pack).
; 3. Graceful recovery when a stale HKCU UninstallString points to an uninstaller whose
;    folder was already deleted from disk.
; 4. Shared services uninstallation hook (when resources\services\services.json is bundled):
;    - Install: deferred to app first launch (shell.ts ensureServices()) so the NSIS
;      installer never cold-boots a headless Electron binary before launching the app.
;    - Uninstall: removes this app as a client (except during --updated). Only the services
;      folder is touched, never ~/Minnex or the pack store.

!macro minnexSetBannerText TEXT
  !ifdef ONE_CLICK
    ${IfNot} ${Silent}
      Push $0
      FindWindow $0 "#32770" "" $hwndparent
      FindWindow $0 "#32770" "" $hwndparent $0
      GetDlgItem $0 $0 1000
      ${If} $0 != 0
        !ifdef WM_SETTEXT
          SendMessage $0 ${WM_SETTEXT} 0 "STR:${TEXT}"
        !else
          SendMessage $0 0x000C 0 "STR:${TEXT}"
        !endif
      ${EndIf}
      Pop $0
    ${EndIf}
  !else
    SetDetailsPrint textonly
    DetailPrint "${TEXT}"
    SetDetailsPrint none
  !endif
!macroend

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

!macro customHeader
  !ifndef BUILD_UNINSTALLER
    !ifdef MINNEX_FAST_EXTRACT
      Var /GLOBAL minnexExtractLastPct

      Function minnexExtractProgressCallback
        Pop $R8
        Pop $R9
        ${If} $R9 != ""
        ${AndIf} $R9 != "0"
          Push $R6
          Push $R7
          System::Int64Op $R8 * 100
          Pop $R6
          System::Int64Op $R6 / $R9
          Pop $R7
          ${If} $R7 < 0
            StrCpy $R7 "0"
          ${ElseIf} $R7 > 100
            StrCpy $R7 "100"
          ${EndIf}
          ${If} $R7 != $minnexExtractLastPct
            StrCpy $minnexExtractLastPct $R7
            !insertmacro minnexSetBannerText "Installing ${PRODUCT_NAME}... ($R7%)"
          ${EndIf}
          Pop $R7
          Pop $R6
        ${EndIf}
      FunctionEnd
    !endif
  !endif
!macroend

!macro customInit
  !insertmacro minnexApplyDefaultInstDir
!macroend

!ifndef ONE_CLICK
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
!endif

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
  !ifdef RUN_AFTER_FINISH
    !insertmacro minnexSetBannerText "Starting ${PRODUCT_NAME}..."
  !else
    !insertmacro minnexSetBannerText "Finishing ${PRODUCT_NAME} setup..."
  !endif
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
