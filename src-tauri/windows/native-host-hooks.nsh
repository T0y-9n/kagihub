!define KEY_VAULT_ADAPTER_IMAGE "connectors\code-rei-adapter-host.exe"
!define KEY_VAULT_ADAPTER_BACKUP "${KEY_VAULT_ADAPTER_IMAGE}.nsis-old"

; MCP clients (Claude, Codex) start runtime\node.exe and start it again the moment it is stopped, so stopping
; it alone lets a client take the file back before the setup writes it ("Error opening file for writing").
!define KEY_VAULT_NODE_IMAGE "runtime\node.exe"
!define KEY_VAULT_NODE_BACKUP "${KEY_VAULT_NODE_IMAGE}.nsis-old"

; Rename on the same volume before stopping the program. Windows allows
; renaming a running image, and its owner cannot start the old path again.
; A backup left by an install that was cut off is replaced, so a program still running from it must have been
; stopped before (KEY_VAULT_STOP_WITHDRAWN_PROCESSES). If the rename still fails, the setup stops here.
!macro KEY_VAULT_WITHDRAW_IMAGE IMAGE BACKUP WHAT
  ${If} ${FileExists} "$INSTDIR\${IMAGE}"
    Delete "$INSTDIR\${BACKUP}"
    System::Call 'Kernel32::MoveFileExW(w "$INSTDIR\${IMAGE}", w "$INSTDIR\${BACKUP}", i 1) i.r0'
    ${If} $0 == 0
      Abort "KagiHub: could not prepare the ${WHAT} for update."
    ${EndIf}
  ${EndIf}
!macroend

!macro KEY_VAULT_WITHDRAW_IMAGES
  !insertmacro KEY_VAULT_WITHDRAW_IMAGE "${KEY_VAULT_ADAPTER_IMAGE}" "${KEY_VAULT_ADAPTER_BACKUP}" "app connector"
  !insertmacro KEY_VAULT_WITHDRAW_IMAGE "${KEY_VAULT_NODE_IMAGE}" "${KEY_VAULT_NODE_BACKUP}" "Node.js runtime"
!macroend

; After the new files are in (or on uninstall): the old names are not needed any more.
!macro KEY_VAULT_FINISH_IMAGE_UPDATES
  Delete "$INSTDIR\${KEY_VAULT_ADAPTER_BACKUP}"
  Delete "$INSTDIR\${KEY_VAULT_NODE_BACKUP}"
!macroend

; Restore the old image if extraction never supplied a replacement.
!macro KEY_VAULT_RESTORE_IMAGE IMAGE BACKUP
  ${If} ${FileExists} "$INSTDIR\${BACKUP}"
  ${AndIfNot} ${FileExists} "$INSTDIR\${IMAGE}"
    Rename "$INSTDIR\${BACKUP}" "$INSTDIR\${IMAGE}"
  ${EndIf}
!macroend

Function .onInstFailed
  !insertmacro KEY_VAULT_RESTORE_IMAGE "${KEY_VAULT_ADAPTER_IMAGE}" "${KEY_VAULT_ADAPTER_BACKUP}"
  !insertmacro KEY_VAULT_RESTORE_IMAGE "${KEY_VAULT_NODE_IMAGE}" "${KEY_VAULT_NODE_BACKUP}"
FunctionEnd

; Match only these executable paths in this installation. WHICH is "all", or "withdrawn" for the old names only.
!macro KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES WHICH
  ; Tauri uses 32-bit Unicode NSIS. PROCESSENTRY32W is 556 bytes in that ABI.
  !if ${NSIS_PTR_SIZE} != 4
    !error "Update the PROCESSENTRY32W layout for this NSIS architecture."
  !endif
  System::Call 'Kernel32::CreateToolhelp32Snapshot(i 2, i 0) p.r0'
  ${If} $0 == -1
    Abort "KagiHub: could not list the installed connection programs."
  ${EndIf}
  System::Alloc 556
  Pop $1
  ${If} $1 == 0
    System::Call 'Kernel32::CloseHandle(p r0)'
    Abort "KagiHub: could not allocate the process list."
  ${EndIf}
  System::Call '*$1(i 556)'
  System::Call 'Kernel32::Process32FirstW(p r0, p r1) i.r2'
  ${If} $2 == 0
    System::Free $1
    System::Call 'Kernel32::CloseHandle(p r0)'
    Abort "KagiHub: could not read the process list."
  ${EndIf}
  StrCpy $8 0
  ${While} $2 != 0
    System::Call '*$1(i, i, i .r3, i, i, i, i, i, i, &w260 .r4)'
    ${If} $4 == "node.exe"
    ${OrIf} $4 == "key-vault-cli.exe"
    ${OrIf} $4 == "key-vault-cli-engine.exe"
    ${OrIf} $4 == "code-rei-adapter-host.exe"
    ${OrIf} $4 == "code-rei-adapter-host.exe.nsis-old"
    ${OrIf} $4 == "node.exe.nsis-old"
      ; Query, terminate, and wait on the same handle. The image path is
      ; available even before the process has loaded its first module.
      System::Call 'Kernel32::OpenProcess(i 0x101001, i 0, i r3) p.r5'
      ${If} $5 != 0
        System::Call 'Kernel32::QueryFullProcessImageNameW(p r5, i 0, w .r6, *i ${NSIS_MAX_STRLEN}) i.r7'
        ${If} $7 != 0
          ${If} $6 == "$INSTDIR\${KEY_VAULT_ADAPTER_BACKUP}"
          ${OrIf} $6 == "$INSTDIR\${KEY_VAULT_NODE_BACKUP}"
          !if "${WHICH}" == "all"
          ${OrIf} $6 == "$INSTDIR\${KEY_VAULT_NODE_IMAGE}"
          ${OrIf} $6 == "$INSTDIR\cli\key-vault-cli.exe"
          ${OrIf} $6 == "$INSTDIR\cli\key-vault-cli-engine.exe"
          ${OrIf} $6 == "$INSTDIR\${KEY_VAULT_ADAPTER_IMAGE}"
          !endif
            System::Call 'Kernel32::TerminateProcess(p r5, i 1)'
            System::Call 'Kernel32::WaitForSingleObject(p r5, i 10000) i.r8'
          ${EndIf}
        ${EndIf}
        System::Call 'Kernel32::CloseHandle(p r5)'
      ${EndIf}
    ${EndIf}
    ${If} $8 != 0
      ${ExitWhile}
    ${EndIf}
    System::Call 'Kernel32::Process32NextW(p r0, p r1) i.r2'
  ${EndWhile}
  System::Free $1
  System::Call 'Kernel32::CloseHandle(p r0)'
  ${If} $8 != 0
    Abort "KagiHub: could not stop the installed connection programs."
  ${EndIf}
!macroend

; Only what still runs under an old name after an install that was cut off. Its owner starts the current name
; again, not this one, so the old name stays free for the next rename.
!macro KEY_VAULT_STOP_WITHDRAWN_PROCESSES
  !insertmacro KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES "withdrawn"
!macroend

; The passkey provider is started by COM and stays up to five idle minutes; a running one would
; keep key-vault-passkey-provider.exe open. Only this install's copy is stopped.
!macro KEY_VAULT_STOP_PASSKEY_PROVIDER
  ; The path travels in the environment: a folder name with a quote in it would break the command text.
  System::Call 'Kernel32::SetEnvironmentVariableW(w "KEY_VAULT_PROVIDER_PATH", w "$INSTDIR\key-vault-passkey-provider.exe") i.r0'
  nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$$t = $$env:KEY_VAULT_PROVIDER_PATH; Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -eq $$t } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue; Wait-Process -Id $$_.ProcessId -Timeout 10 -ErrorAction SilentlyContinue }"`
  Pop $0
!macroend

; Takes Key-Vault out of Windows' passkey providers and removes its identity package, so no provider
; points at files the uninstall is about to delete. Both do nothing when it was never switched on.
!macro KEY_VAULT_REMOVE_PASSKEY_PROVIDER
  nsExec::Exec `"$INSTDIR\key-vault-passkey-provider.exe" unregister`
  Pop $0
  nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Get-AppxPackage -Name Ryuko.KeyVault.PasskeyProvider | Remove-AppxPackage -ErrorAction SilentlyContinue"`
  Pop $0
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Tauri checks the desktop after this hook as well. Close it here so it
  ; cannot restart the broker while its runtime is being replaced.
  !ifmacrodef CheckIfAppIsRunning
    !insertmacro CheckIfAppIsRunning "${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  !endif
  !insertmacro KEY_VAULT_STOP_PASSKEY_PROVIDER
  !insertmacro KEY_VAULT_STOP_WITHDRAWN_PROCESSES
  !insertmacro KEY_VAULT_WITHDRAW_IMAGES
  !insertmacro KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES "all"
!macroend

!define KEY_VAULT_BROKER_MIGRATION_SCRIPT "${__FILEDIR__}\migrate_broker_settings.ps1"

!macro NSIS_HOOK_POSTINSTALL
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=migrate_broker_settings.ps1 "${KEY_VAULT_BROKER_MIGRATION_SCRIPT}"
  ; Check the embedded script before executing it from memory in the elevated process.
  nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$env:PSModulePath=[IO.Path]::Combine($$PSHOME,'Modules'); try { $$s=[IO.File]::ReadAllText('migrate_broker_settings.ps1').Replace(([string][char]13+[char]10),[string][char]10); $$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($$s))).Replace('-',''); if ($$h -cne 'C1D41E28BA8DAD6AEE608548A53376960FE316E7F86EBF41EC13DCC56FEBDB18') { exit 1 }; & ([scriptblock]::Create($$s)) } catch { exit 1 }"`
  Pop $0
  SetOutPath "$INSTDIR"
  ${If} $0 != "0"
    Abort "KagiHub: server install settings migration failed."
  ${EndIf}
  !insertmacro KEY_VAULT_FINISH_IMAGE_UPDATES
  ; Register the connector as a Code:Rei-managed app so the broker pairs it without a person,
  ; also after this install replaced it with a new version (spec 82-84). HKLM: admin-only.
  SetRegView 64
  WriteRegStr HKLM "SOFTWARE\Ryuko\Key-Vault\ManagedApps" "code-rei-adapter-host" "$INSTDIR\${KEY_VAULT_ADAPTER_IMAGE}"
  SetRegView lastused
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro KEY_VAULT_STOP_INSTALLED_CONNECTION_PROCESSES "all"
  ; No old-name image may be left behind in the folder being removed.
  !insertmacro KEY_VAULT_FINISH_IMAGE_UPDATES
  !insertmacro KEY_VAULT_STOP_PASSKEY_PROVIDER
  !insertmacro KEY_VAULT_REMOVE_PASSKEY_PROVIDER
  SetRegView 64
  DeleteRegValue HKLM "SOFTWARE\Ryuko\Key-Vault\ManagedApps" "code-rei-adapter-host"
  SetRegView lastused
  ; This only removes Native Messaging registration from the current account's HKCU.
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\link.ryuko.keyvault.fill"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\link.ryuko.keyvault.fill"
  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\link.ryuko.keyvault.fill"
  Delete "$LOCALAPPDATA\Key Vault\native-messaging\link.ryuko.keyvault.fill.json"
  Delete "$LOCALAPPDATA\Key Vault\native-messaging\link.ryuko.keyvault.fill.firefox.json"
  RMDir "$LOCALAPPDATA\Key Vault\native-messaging"
!macroend
