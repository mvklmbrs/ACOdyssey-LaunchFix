EXTERN g_wts_procs : QWORD
EXTERN EnsureRealWtsLoaded : PROC

.code

wts_lazy_resolve PROC
    push r11
    push rcx
    push rdx
    push r8
    push r9
    sub rsp, 96
    movdqu xmmword ptr [rsp + 32], xmm0
    movdqu xmmword ptr [rsp + 48], xmm1
    movdqu xmmword ptr [rsp + 64], xmm2
    movdqu xmmword ptr [rsp + 80], xmm3
    call EnsureRealWtsLoaded
    movdqu xmm0, xmmword ptr [rsp + 32]
    movdqu xmm1, xmmword ptr [rsp + 48]
    movdqu xmm2, xmmword ptr [rsp + 64]
    movdqu xmm3, xmmword ptr [rsp + 80]
    add rsp, 96
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop r11
    lea rax, g_wts_procs
    mov rax, qword ptr [rax + r11]
    jmp rax
wts_lazy_resolve ENDP

PUBLIC proxy_EXPERIMENTAL_WTSCreateHeadlessSession
proxy_EXPERIMENTAL_WTSCreateHeadlessSession PROC
    mov rax, qword ptr [g_wts_procs + 0]
    test rax, rax
    jz lazy_EXPERIMENTAL_WTSCreateHeadlessSession
    jmp rax
lazy_EXPERIMENTAL_WTSCreateHeadlessSession:
    mov r11d, 0
    jmp wts_lazy_resolve
proxy_EXPERIMENTAL_WTSCreateHeadlessSession ENDP

PUBLIC proxy_EXPERIMENTAL_WTSStopHeadlessSession
proxy_EXPERIMENTAL_WTSStopHeadlessSession PROC
    mov rax, qword ptr [g_wts_procs + 8]
    test rax, rax
    jz lazy_EXPERIMENTAL_WTSStopHeadlessSession
    jmp rax
lazy_EXPERIMENTAL_WTSStopHeadlessSession:
    mov r11d, 8
    jmp wts_lazy_resolve
proxy_EXPERIMENTAL_WTSStopHeadlessSession ENDP

PUBLIC proxy_IsInteractiveUserSession
proxy_IsInteractiveUserSession PROC
    mov rax, qword ptr [g_wts_procs + 16]
    test rax, rax
    jz lazy_IsInteractiveUserSession
    jmp rax
lazy_IsInteractiveUserSession:
    mov r11d, 16
    jmp wts_lazy_resolve
proxy_IsInteractiveUserSession ENDP

PUBLIC proxy_QueryActiveSession
proxy_QueryActiveSession PROC
    mov rax, qword ptr [g_wts_procs + 24]
    test rax, rax
    jz lazy_QueryActiveSession
    jmp rax
lazy_QueryActiveSession:
    mov r11d, 24
    jmp wts_lazy_resolve
proxy_QueryActiveSession ENDP

PUBLIC proxy_QueryUserToken
proxy_QueryUserToken PROC
    mov rax, qword ptr [g_wts_procs + 32]
    test rax, rax
    jz lazy_QueryUserToken
    jmp rax
lazy_QueryUserToken:
    mov r11d, 32
    jmp wts_lazy_resolve
proxy_QueryUserToken ENDP

PUBLIC proxy_RegisterUsertokenForNoWinlogon
proxy_RegisterUsertokenForNoWinlogon PROC
    mov rax, qword ptr [g_wts_procs + 40]
    test rax, rax
    jz lazy_RegisterUsertokenForNoWinlogon
    jmp rax
lazy_RegisterUsertokenForNoWinlogon:
    mov r11d, 40
    jmp wts_lazy_resolve
proxy_RegisterUsertokenForNoWinlogon ENDP

PUBLIC proxy_WTSActiveSessionExists
proxy_WTSActiveSessionExists PROC
    mov rax, qword ptr [g_wts_procs + 48]
    test rax, rax
    jz lazy_WTSActiveSessionExists
    jmp rax
lazy_WTSActiveSessionExists:
    mov r11d, 48
    jmp wts_lazy_resolve
proxy_WTSActiveSessionExists ENDP

PUBLIC proxy_WTSCloseServer
proxy_WTSCloseServer PROC
    mov rax, qword ptr [g_wts_procs + 56]
    test rax, rax
    jz lazy_WTSCloseServer
    jmp rax
lazy_WTSCloseServer:
    mov r11d, 56
    jmp wts_lazy_resolve
proxy_WTSCloseServer ENDP

PUBLIC proxy_WTSCloudAuthClose
proxy_WTSCloudAuthClose PROC
    mov rax, qword ptr [g_wts_procs + 64]
    test rax, rax
    jz lazy_WTSCloudAuthClose
    jmp rax
lazy_WTSCloudAuthClose:
    mov r11d, 64
    jmp wts_lazy_resolve
proxy_WTSCloudAuthClose ENDP

PUBLIC proxy_WTSCloudAuthConvertAssertionToSerializedUserCredential
proxy_WTSCloudAuthConvertAssertionToSerializedUserCredential PROC
    mov rax, qword ptr [g_wts_procs + 72]
    test rax, rax
    jz lazy_WTSCloudAuthConvertAssertionToSerializedUserCredential
    jmp rax
lazy_WTSCloudAuthConvertAssertionToSerializedUserCredential:
    mov r11d, 72
    jmp wts_lazy_resolve
proxy_WTSCloudAuthConvertAssertionToSerializedUserCredential ENDP

PUBLIC proxy_WTSCloudAuthDuplicateSerializedUserCredential
proxy_WTSCloudAuthDuplicateSerializedUserCredential PROC
    mov rax, qword ptr [g_wts_procs + 80]
    test rax, rax
    jz lazy_WTSCloudAuthDuplicateSerializedUserCredential
    jmp rax
lazy_WTSCloudAuthDuplicateSerializedUserCredential:
    mov r11d, 80
    jmp wts_lazy_resolve
proxy_WTSCloudAuthDuplicateSerializedUserCredential ENDP

PUBLIC proxy_WTSCloudAuthGetServerNonce
proxy_WTSCloudAuthGetServerNonce PROC
    mov rax, qword ptr [g_wts_procs + 88]
    test rax, rax
    jz lazy_WTSCloudAuthGetServerNonce
    jmp rax
lazy_WTSCloudAuthGetServerNonce:
    mov r11d, 88
    jmp wts_lazy_resolve
proxy_WTSCloudAuthGetServerNonce ENDP

PUBLIC proxy_WTSCloudAuthNetworkLogonWithSerializedCredential
proxy_WTSCloudAuthNetworkLogonWithSerializedCredential PROC
    mov rax, qword ptr [g_wts_procs + 96]
    test rax, rax
    jz lazy_WTSCloudAuthNetworkLogonWithSerializedCredential
    jmp rax
lazy_WTSCloudAuthNetworkLogonWithSerializedCredential:
    mov r11d, 96
    jmp wts_lazy_resolve
proxy_WTSCloudAuthNetworkLogonWithSerializedCredential ENDP

PUBLIC proxy_WTSCloudAuthOpen
proxy_WTSCloudAuthOpen PROC
    mov rax, qword ptr [g_wts_procs + 104]
    test rax, rax
    jz lazy_WTSCloudAuthOpen
    jmp rax
lazy_WTSCloudAuthOpen:
    mov r11d, 104
    jmp wts_lazy_resolve
proxy_WTSCloudAuthOpen ENDP

PUBLIC proxy_WTSConnectSessionA
proxy_WTSConnectSessionA PROC
    mov rax, qword ptr [g_wts_procs + 112]
    test rax, rax
    jz lazy_WTSConnectSessionA
    jmp rax
lazy_WTSConnectSessionA:
    mov r11d, 112
    jmp wts_lazy_resolve
proxy_WTSConnectSessionA ENDP

PUBLIC proxy_WTSConnectSessionW
proxy_WTSConnectSessionW PROC
    mov rax, qword ptr [g_wts_procs + 120]
    test rax, rax
    jz lazy_WTSConnectSessionW
    jmp rax
lazy_WTSConnectSessionW:
    mov r11d, 120
    jmp wts_lazy_resolve
proxy_WTSConnectSessionW ENDP

PUBLIC proxy_WTSCreateListenerA
proxy_WTSCreateListenerA PROC
    mov rax, qword ptr [g_wts_procs + 128]
    test rax, rax
    jz lazy_WTSCreateListenerA
    jmp rax
lazy_WTSCreateListenerA:
    mov r11d, 128
    jmp wts_lazy_resolve
proxy_WTSCreateListenerA ENDP

PUBLIC proxy_WTSCreateListenerW
proxy_WTSCreateListenerW PROC
    mov rax, qword ptr [g_wts_procs + 136]
    test rax, rax
    jz lazy_WTSCreateListenerW
    jmp rax
lazy_WTSCreateListenerW:
    mov r11d, 136
    jmp wts_lazy_resolve
proxy_WTSCreateListenerW ENDP

PUBLIC proxy_WTSDisconnectSession
proxy_WTSDisconnectSession PROC
    mov rax, qword ptr [g_wts_procs + 144]
    test rax, rax
    jz lazy_WTSDisconnectSession
    jmp rax
lazy_WTSDisconnectSession:
    mov r11d, 144
    jmp wts_lazy_resolve
proxy_WTSDisconnectSession ENDP

PUBLIC proxy_WTSEnableChildSessions
proxy_WTSEnableChildSessions PROC
    mov rax, qword ptr [g_wts_procs + 152]
    test rax, rax
    jz lazy_WTSEnableChildSessions
    jmp rax
lazy_WTSEnableChildSessions:
    mov r11d, 152
    jmp wts_lazy_resolve
proxy_WTSEnableChildSessions ENDP

PUBLIC proxy_WTSEnumerateListenersA
proxy_WTSEnumerateListenersA PROC
    mov rax, qword ptr [g_wts_procs + 160]
    test rax, rax
    jz lazy_WTSEnumerateListenersA
    jmp rax
lazy_WTSEnumerateListenersA:
    mov r11d, 160
    jmp wts_lazy_resolve
proxy_WTSEnumerateListenersA ENDP

PUBLIC proxy_WTSEnumerateListenersW
proxy_WTSEnumerateListenersW PROC
    mov rax, qword ptr [g_wts_procs + 168]
    test rax, rax
    jz lazy_WTSEnumerateListenersW
    jmp rax
lazy_WTSEnumerateListenersW:
    mov r11d, 168
    jmp wts_lazy_resolve
proxy_WTSEnumerateListenersW ENDP

PUBLIC proxy_WTSEnumerateProcessesA
proxy_WTSEnumerateProcessesA PROC
    mov rax, qword ptr [g_wts_procs + 176]
    test rax, rax
    jz lazy_WTSEnumerateProcessesA
    jmp rax
lazy_WTSEnumerateProcessesA:
    mov r11d, 176
    jmp wts_lazy_resolve
proxy_WTSEnumerateProcessesA ENDP

PUBLIC proxy_WTSEnumerateProcessesExA
proxy_WTSEnumerateProcessesExA PROC
    mov rax, qword ptr [g_wts_procs + 184]
    test rax, rax
    jz lazy_WTSEnumerateProcessesExA
    jmp rax
lazy_WTSEnumerateProcessesExA:
    mov r11d, 184
    jmp wts_lazy_resolve
proxy_WTSEnumerateProcessesExA ENDP

PUBLIC proxy_WTSEnumerateProcessesExW
proxy_WTSEnumerateProcessesExW PROC
    mov rax, qword ptr [g_wts_procs + 192]
    test rax, rax
    jz lazy_WTSEnumerateProcessesExW
    jmp rax
lazy_WTSEnumerateProcessesExW:
    mov r11d, 192
    jmp wts_lazy_resolve
proxy_WTSEnumerateProcessesExW ENDP

PUBLIC proxy_WTSEnumerateProcessesW
proxy_WTSEnumerateProcessesW PROC
    mov rax, qword ptr [g_wts_procs + 200]
    test rax, rax
    jz lazy_WTSEnumerateProcessesW
    jmp rax
lazy_WTSEnumerateProcessesW:
    mov r11d, 200
    jmp wts_lazy_resolve
proxy_WTSEnumerateProcessesW ENDP

PUBLIC proxy_WTSEnumerateServersA
proxy_WTSEnumerateServersA PROC
    mov rax, qword ptr [g_wts_procs + 208]
    test rax, rax
    jz lazy_WTSEnumerateServersA
    jmp rax
lazy_WTSEnumerateServersA:
    mov r11d, 208
    jmp wts_lazy_resolve
proxy_WTSEnumerateServersA ENDP

PUBLIC proxy_WTSEnumerateServersW
proxy_WTSEnumerateServersW PROC
    mov rax, qword ptr [g_wts_procs + 216]
    test rax, rax
    jz lazy_WTSEnumerateServersW
    jmp rax
lazy_WTSEnumerateServersW:
    mov r11d, 216
    jmp wts_lazy_resolve
proxy_WTSEnumerateServersW ENDP

PUBLIC proxy_WTSEnumerateSessionsA
proxy_WTSEnumerateSessionsA PROC
    mov rax, qword ptr [g_wts_procs + 224]
    test rax, rax
    jz lazy_WTSEnumerateSessionsA
    jmp rax
lazy_WTSEnumerateSessionsA:
    mov r11d, 224
    jmp wts_lazy_resolve
proxy_WTSEnumerateSessionsA ENDP

PUBLIC proxy_WTSEnumerateSessionsExA
proxy_WTSEnumerateSessionsExA PROC
    mov rax, qword ptr [g_wts_procs + 232]
    test rax, rax
    jz lazy_WTSEnumerateSessionsExA
    jmp rax
lazy_WTSEnumerateSessionsExA:
    mov r11d, 232
    jmp wts_lazy_resolve
proxy_WTSEnumerateSessionsExA ENDP

PUBLIC proxy_WTSEnumerateSessionsExW
proxy_WTSEnumerateSessionsExW PROC
    mov rax, qword ptr [g_wts_procs + 240]
    test rax, rax
    jz lazy_WTSEnumerateSessionsExW
    jmp rax
lazy_WTSEnumerateSessionsExW:
    mov r11d, 240
    jmp wts_lazy_resolve
proxy_WTSEnumerateSessionsExW ENDP

PUBLIC proxy_WTSEnumerateSessionsW
proxy_WTSEnumerateSessionsW PROC
    mov rax, qword ptr [g_wts_procs + 248]
    test rax, rax
    jz lazy_WTSEnumerateSessionsW
    jmp rax
lazy_WTSEnumerateSessionsW:
    mov r11d, 248
    jmp wts_lazy_resolve
proxy_WTSEnumerateSessionsW ENDP

PUBLIC proxy_WTSFreeMemory
proxy_WTSFreeMemory PROC
    mov rax, qword ptr [g_wts_procs + 256]
    test rax, rax
    jz lazy_WTSFreeMemory
    jmp rax
lazy_WTSFreeMemory:
    mov r11d, 256
    jmp wts_lazy_resolve
proxy_WTSFreeMemory ENDP

PUBLIC proxy_WTSFreeMemoryExA
proxy_WTSFreeMemoryExA PROC
    mov rax, qword ptr [g_wts_procs + 264]
    test rax, rax
    jz lazy_WTSFreeMemoryExA
    jmp rax
lazy_WTSFreeMemoryExA:
    mov r11d, 264
    jmp wts_lazy_resolve
proxy_WTSFreeMemoryExA ENDP

PUBLIC proxy_WTSFreeMemoryExW
proxy_WTSFreeMemoryExW PROC
    mov rax, qword ptr [g_wts_procs + 272]
    test rax, rax
    jz lazy_WTSFreeMemoryExW
    jmp rax
lazy_WTSFreeMemoryExW:
    mov r11d, 272
    jmp wts_lazy_resolve
proxy_WTSFreeMemoryExW ENDP

PUBLIC proxy_WTSGetChildSessionId
proxy_WTSGetChildSessionId PROC
    mov rax, qword ptr [g_wts_procs + 280]
    test rax, rax
    jz lazy_WTSGetChildSessionId
    jmp rax
lazy_WTSGetChildSessionId:
    mov r11d, 280
    jmp wts_lazy_resolve
proxy_WTSGetChildSessionId ENDP

PUBLIC proxy_WTSGetListenerSecurityA
proxy_WTSGetListenerSecurityA PROC
    mov rax, qword ptr [g_wts_procs + 288]
    test rax, rax
    jz lazy_WTSGetListenerSecurityA
    jmp rax
lazy_WTSGetListenerSecurityA:
    mov r11d, 288
    jmp wts_lazy_resolve
proxy_WTSGetListenerSecurityA ENDP

PUBLIC proxy_WTSGetListenerSecurityW
proxy_WTSGetListenerSecurityW PROC
    mov rax, qword ptr [g_wts_procs + 296]
    test rax, rax
    jz lazy_WTSGetListenerSecurityW
    jmp rax
lazy_WTSGetListenerSecurityW:
    mov r11d, 296
    jmp wts_lazy_resolve
proxy_WTSGetListenerSecurityW ENDP

PUBLIC proxy_WTSIsChildSessionsEnabled
proxy_WTSIsChildSessionsEnabled PROC
    mov rax, qword ptr [g_wts_procs + 304]
    test rax, rax
    jz lazy_WTSIsChildSessionsEnabled
    jmp rax
lazy_WTSIsChildSessionsEnabled:
    mov r11d, 304
    jmp wts_lazy_resolve
proxy_WTSIsChildSessionsEnabled ENDP

PUBLIC proxy_WTSLogoffSession
proxy_WTSLogoffSession PROC
    mov rax, qword ptr [g_wts_procs + 312]
    test rax, rax
    jz lazy_WTSLogoffSession
    jmp rax
lazy_WTSLogoffSession:
    mov r11d, 312
    jmp wts_lazy_resolve
proxy_WTSLogoffSession ENDP

PUBLIC proxy_WTSOpenServerA
proxy_WTSOpenServerA PROC
    mov rax, qword ptr [g_wts_procs + 320]
    test rax, rax
    jz lazy_WTSOpenServerA
    jmp rax
lazy_WTSOpenServerA:
    mov r11d, 320
    jmp wts_lazy_resolve
proxy_WTSOpenServerA ENDP

PUBLIC proxy_WTSOpenServerExA
proxy_WTSOpenServerExA PROC
    mov rax, qword ptr [g_wts_procs + 328]
    test rax, rax
    jz lazy_WTSOpenServerExA
    jmp rax
lazy_WTSOpenServerExA:
    mov r11d, 328
    jmp wts_lazy_resolve
proxy_WTSOpenServerExA ENDP

PUBLIC proxy_WTSOpenServerExW
proxy_WTSOpenServerExW PROC
    mov rax, qword ptr [g_wts_procs + 336]
    test rax, rax
    jz lazy_WTSOpenServerExW
    jmp rax
lazy_WTSOpenServerExW:
    mov r11d, 336
    jmp wts_lazy_resolve
proxy_WTSOpenServerExW ENDP

PUBLIC proxy_WTSOpenServerW
proxy_WTSOpenServerW PROC
    mov rax, qword ptr [g_wts_procs + 344]
    test rax, rax
    jz lazy_WTSOpenServerW
    jmp rax
lazy_WTSOpenServerW:
    mov r11d, 344
    jmp wts_lazy_resolve
proxy_WTSOpenServerW ENDP

PUBLIC proxy_WTSQueryListenerConfigA
proxy_WTSQueryListenerConfigA PROC
    mov rax, qword ptr [g_wts_procs + 352]
    test rax, rax
    jz lazy_WTSQueryListenerConfigA
    jmp rax
lazy_WTSQueryListenerConfigA:
    mov r11d, 352
    jmp wts_lazy_resolve
proxy_WTSQueryListenerConfigA ENDP

PUBLIC proxy_WTSQueryListenerConfigW
proxy_WTSQueryListenerConfigW PROC
    mov rax, qword ptr [g_wts_procs + 360]
    test rax, rax
    jz lazy_WTSQueryListenerConfigW
    jmp rax
lazy_WTSQueryListenerConfigW:
    mov r11d, 360
    jmp wts_lazy_resolve
proxy_WTSQueryListenerConfigW ENDP

PUBLIC proxy_WTSQuerySessionInformationA
proxy_WTSQuerySessionInformationA PROC
    mov rax, qword ptr [g_wts_procs + 368]
    test rax, rax
    jz lazy_WTSQuerySessionInformationA
    jmp rax
lazy_WTSQuerySessionInformationA:
    mov r11d, 368
    jmp wts_lazy_resolve
proxy_WTSQuerySessionInformationA ENDP

PUBLIC proxy_WTSQuerySessionInformationW
proxy_WTSQuerySessionInformationW PROC
    mov rax, qword ptr [g_wts_procs + 376]
    test rax, rax
    jz lazy_WTSQuerySessionInformationW
    jmp rax
lazy_WTSQuerySessionInformationW:
    mov r11d, 376
    jmp wts_lazy_resolve
proxy_WTSQuerySessionInformationW ENDP

PUBLIC proxy_WTSQueryUserConfigA
proxy_WTSQueryUserConfigA PROC
    mov rax, qword ptr [g_wts_procs + 384]
    test rax, rax
    jz lazy_WTSQueryUserConfigA
    jmp rax
lazy_WTSQueryUserConfigA:
    mov r11d, 384
    jmp wts_lazy_resolve
proxy_WTSQueryUserConfigA ENDP

PUBLIC proxy_WTSQueryUserConfigW
proxy_WTSQueryUserConfigW PROC
    mov rax, qword ptr [g_wts_procs + 392]
    test rax, rax
    jz lazy_WTSQueryUserConfigW
    jmp rax
lazy_WTSQueryUserConfigW:
    mov r11d, 392
    jmp wts_lazy_resolve
proxy_WTSQueryUserConfigW ENDP

PUBLIC proxy_WTSQueryUserToken
proxy_WTSQueryUserToken PROC
    mov rax, qword ptr [g_wts_procs + 400]
    test rax, rax
    jz lazy_WTSQueryUserToken
    jmp rax
lazy_WTSQueryUserToken:
    mov r11d, 400
    jmp wts_lazy_resolve
proxy_WTSQueryUserToken ENDP

PUBLIC proxy_WTSRegisterSessionNotification
proxy_WTSRegisterSessionNotification PROC
    mov rax, qword ptr [g_wts_procs + 408]
    test rax, rax
    jz lazy_WTSRegisterSessionNotification
    jmp rax
lazy_WTSRegisterSessionNotification:
    mov r11d, 408
    jmp wts_lazy_resolve
proxy_WTSRegisterSessionNotification ENDP

PUBLIC proxy_WTSRegisterSessionNotificationEx
proxy_WTSRegisterSessionNotificationEx PROC
    mov rax, qword ptr [g_wts_procs + 416]
    test rax, rax
    jz lazy_WTSRegisterSessionNotificationEx
    jmp rax
lazy_WTSRegisterSessionNotificationEx:
    mov r11d, 416
    jmp wts_lazy_resolve
proxy_WTSRegisterSessionNotificationEx ENDP

PUBLIC proxy_WTSSendMessageA
proxy_WTSSendMessageA PROC
    mov rax, qword ptr [g_wts_procs + 424]
    test rax, rax
    jz lazy_WTSSendMessageA
    jmp rax
lazy_WTSSendMessageA:
    mov r11d, 424
    jmp wts_lazy_resolve
proxy_WTSSendMessageA ENDP

PUBLIC proxy_WTSSendMessageW
proxy_WTSSendMessageW PROC
    mov rax, qword ptr [g_wts_procs + 432]
    test rax, rax
    jz lazy_WTSSendMessageW
    jmp rax
lazy_WTSSendMessageW:
    mov r11d, 432
    jmp wts_lazy_resolve
proxy_WTSSendMessageW ENDP

PUBLIC proxy_WTSSetListenerSecurityA
proxy_WTSSetListenerSecurityA PROC
    mov rax, qword ptr [g_wts_procs + 440]
    test rax, rax
    jz lazy_WTSSetListenerSecurityA
    jmp rax
lazy_WTSSetListenerSecurityA:
    mov r11d, 440
    jmp wts_lazy_resolve
proxy_WTSSetListenerSecurityA ENDP

PUBLIC proxy_WTSSetListenerSecurityW
proxy_WTSSetListenerSecurityW PROC
    mov rax, qword ptr [g_wts_procs + 448]
    test rax, rax
    jz lazy_WTSSetListenerSecurityW
    jmp rax
lazy_WTSSetListenerSecurityW:
    mov r11d, 448
    jmp wts_lazy_resolve
proxy_WTSSetListenerSecurityW ENDP

PUBLIC proxy_WTSSetRenderHint
proxy_WTSSetRenderHint PROC
    mov rax, qword ptr [g_wts_procs + 456]
    test rax, rax
    jz lazy_WTSSetRenderHint
    jmp rax
lazy_WTSSetRenderHint:
    mov r11d, 456
    jmp wts_lazy_resolve
proxy_WTSSetRenderHint ENDP

PUBLIC proxy_WTSSetSessionInformationA
proxy_WTSSetSessionInformationA PROC
    mov rax, qword ptr [g_wts_procs + 464]
    test rax, rax
    jz lazy_WTSSetSessionInformationA
    jmp rax
lazy_WTSSetSessionInformationA:
    mov r11d, 464
    jmp wts_lazy_resolve
proxy_WTSSetSessionInformationA ENDP

PUBLIC proxy_WTSSetSessionInformationW
proxy_WTSSetSessionInformationW PROC
    mov rax, qword ptr [g_wts_procs + 472]
    test rax, rax
    jz lazy_WTSSetSessionInformationW
    jmp rax
lazy_WTSSetSessionInformationW:
    mov r11d, 472
    jmp wts_lazy_resolve
proxy_WTSSetSessionInformationW ENDP

PUBLIC proxy_WTSSetUserConfigA
proxy_WTSSetUserConfigA PROC
    mov rax, qword ptr [g_wts_procs + 480]
    test rax, rax
    jz lazy_WTSSetUserConfigA
    jmp rax
lazy_WTSSetUserConfigA:
    mov r11d, 480
    jmp wts_lazy_resolve
proxy_WTSSetUserConfigA ENDP

PUBLIC proxy_WTSSetUserConfigW
proxy_WTSSetUserConfigW PROC
    mov rax, qword ptr [g_wts_procs + 488]
    test rax, rax
    jz lazy_WTSSetUserConfigW
    jmp rax
lazy_WTSSetUserConfigW:
    mov r11d, 488
    jmp wts_lazy_resolve
proxy_WTSSetUserConfigW ENDP

PUBLIC proxy_WTSShutdownSystem
proxy_WTSShutdownSystem PROC
    mov rax, qword ptr [g_wts_procs + 496]
    test rax, rax
    jz lazy_WTSShutdownSystem
    jmp rax
lazy_WTSShutdownSystem:
    mov r11d, 496
    jmp wts_lazy_resolve
proxy_WTSShutdownSystem ENDP

PUBLIC proxy_WTSStartRemoteControlSessionA
proxy_WTSStartRemoteControlSessionA PROC
    mov rax, qword ptr [g_wts_procs + 504]
    test rax, rax
    jz lazy_WTSStartRemoteControlSessionA
    jmp rax
lazy_WTSStartRemoteControlSessionA:
    mov r11d, 504
    jmp wts_lazy_resolve
proxy_WTSStartRemoteControlSessionA ENDP

PUBLIC proxy_WTSStartRemoteControlSessionW
proxy_WTSStartRemoteControlSessionW PROC
    mov rax, qword ptr [g_wts_procs + 512]
    test rax, rax
    jz lazy_WTSStartRemoteControlSessionW
    jmp rax
lazy_WTSStartRemoteControlSessionW:
    mov r11d, 512
    jmp wts_lazy_resolve
proxy_WTSStartRemoteControlSessionW ENDP

PUBLIC proxy_WTSStopRemoteControlSession
proxy_WTSStopRemoteControlSession PROC
    mov rax, qword ptr [g_wts_procs + 520]
    test rax, rax
    jz lazy_WTSStopRemoteControlSession
    jmp rax
lazy_WTSStopRemoteControlSession:
    mov r11d, 520
    jmp wts_lazy_resolve
proxy_WTSStopRemoteControlSession ENDP

PUBLIC proxy_WTSTerminateProcess
proxy_WTSTerminateProcess PROC
    mov rax, qword ptr [g_wts_procs + 528]
    test rax, rax
    jz lazy_WTSTerminateProcess
    jmp rax
lazy_WTSTerminateProcess:
    mov r11d, 528
    jmp wts_lazy_resolve
proxy_WTSTerminateProcess ENDP

PUBLIC proxy_WTSUnRegisterSessionNotification
proxy_WTSUnRegisterSessionNotification PROC
    mov rax, qword ptr [g_wts_procs + 536]
    test rax, rax
    jz lazy_WTSUnRegisterSessionNotification
    jmp rax
lazy_WTSUnRegisterSessionNotification:
    mov r11d, 536
    jmp wts_lazy_resolve
proxy_WTSUnRegisterSessionNotification ENDP

PUBLIC proxy_WTSUnRegisterSessionNotificationEx
proxy_WTSUnRegisterSessionNotificationEx PROC
    mov rax, qword ptr [g_wts_procs + 544]
    test rax, rax
    jz lazy_WTSUnRegisterSessionNotificationEx
    jmp rax
lazy_WTSUnRegisterSessionNotificationEx:
    mov r11d, 544
    jmp wts_lazy_resolve
proxy_WTSUnRegisterSessionNotificationEx ENDP

PUBLIC proxy_WTSVirtualChannelClose
proxy_WTSVirtualChannelClose PROC
    mov rax, qword ptr [g_wts_procs + 552]
    test rax, rax
    jz lazy_WTSVirtualChannelClose
    jmp rax
lazy_WTSVirtualChannelClose:
    mov r11d, 552
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelClose ENDP

PUBLIC proxy_WTSVirtualChannelOpen
proxy_WTSVirtualChannelOpen PROC
    mov rax, qword ptr [g_wts_procs + 560]
    test rax, rax
    jz lazy_WTSVirtualChannelOpen
    jmp rax
lazy_WTSVirtualChannelOpen:
    mov r11d, 560
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelOpen ENDP

PUBLIC proxy_WTSVirtualChannelOpenEx
proxy_WTSVirtualChannelOpenEx PROC
    mov rax, qword ptr [g_wts_procs + 568]
    test rax, rax
    jz lazy_WTSVirtualChannelOpenEx
    jmp rax
lazy_WTSVirtualChannelOpenEx:
    mov r11d, 568
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelOpenEx ENDP

PUBLIC proxy_WTSVirtualChannelPurgeInput
proxy_WTSVirtualChannelPurgeInput PROC
    mov rax, qword ptr [g_wts_procs + 576]
    test rax, rax
    jz lazy_WTSVirtualChannelPurgeInput
    jmp rax
lazy_WTSVirtualChannelPurgeInput:
    mov r11d, 576
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelPurgeInput ENDP

PUBLIC proxy_WTSVirtualChannelPurgeOutput
proxy_WTSVirtualChannelPurgeOutput PROC
    mov rax, qword ptr [g_wts_procs + 584]
    test rax, rax
    jz lazy_WTSVirtualChannelPurgeOutput
    jmp rax
lazy_WTSVirtualChannelPurgeOutput:
    mov r11d, 584
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelPurgeOutput ENDP

PUBLIC proxy_WTSVirtualChannelQuery
proxy_WTSVirtualChannelQuery PROC
    mov rax, qword ptr [g_wts_procs + 592]
    test rax, rax
    jz lazy_WTSVirtualChannelQuery
    jmp rax
lazy_WTSVirtualChannelQuery:
    mov r11d, 592
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelQuery ENDP

PUBLIC proxy_WTSVirtualChannelRead
proxy_WTSVirtualChannelRead PROC
    mov rax, qword ptr [g_wts_procs + 600]
    test rax, rax
    jz lazy_WTSVirtualChannelRead
    jmp rax
lazy_WTSVirtualChannelRead:
    mov r11d, 600
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelRead ENDP

PUBLIC proxy_WTSVirtualChannelWrite
proxy_WTSVirtualChannelWrite PROC
    mov rax, qword ptr [g_wts_procs + 608]
    test rax, rax
    jz lazy_WTSVirtualChannelWrite
    jmp rax
lazy_WTSVirtualChannelWrite:
    mov r11d, 608
    jmp wts_lazy_resolve
proxy_WTSVirtualChannelWrite ENDP

PUBLIC proxy_WTSWaitSystemEvent
proxy_WTSWaitSystemEvent PROC
    mov rax, qword ptr [g_wts_procs + 616]
    test rax, rax
    jz lazy_WTSWaitSystemEvent
    jmp rax
lazy_WTSWaitSystemEvent:
    mov r11d, 616
    jmp wts_lazy_resolve
proxy_WTSWaitSystemEvent ENDP

END
