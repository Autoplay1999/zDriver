; Minimal x64 direct syscall thunks for zDriver client.
; Preserves RSP unchanged so stack arguments (5..11) remain at [RSP+28h..].

.code

EXTERN g_SsnNtDeviceIoControlFile:DWORD
EXTERN g_SsnNtCreateFile:DWORD
EXTERN g_SsnNtClose:DWORD
EXTERN g_SsnNtQuerySystemInformation:DWORD

ALIGN 16
_zInvalidSsn PROC
    mov eax, 0C000007Ah ; STATUS_PROCEDURE_NOT_FOUND
    ret
_zInvalidSsn ENDP

DEFINE_SYSCALL_STUB MACRO Name, SsnVar
ALIGN 16
PUBLIC Name
Name PROC
    mov eax, SsnVar
    cmp eax, 0FFFFFFFFh
    je  _zInvalidSsn
    mov r10, rcx
    syscall
    ret
Name ENDP
ENDM

DEFINE_SYSCALL_STUB zNtDeviceIoControlFile, g_SsnNtDeviceIoControlFile
DEFINE_SYSCALL_STUB zNtCreateFile, g_SsnNtCreateFile
DEFINE_SYSCALL_STUB zNtClose, g_SsnNtClose
DEFINE_SYSCALL_STUB zNtQuerySystemInformation, g_SsnNtQuerySystemInformation

END
