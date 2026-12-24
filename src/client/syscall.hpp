#pragma once

#include <KNSoft/NDK/NDK.h>
#include <cstdint>

namespace zdrv::syscall {

constexpr uint32_t kInvalidSsn = 0xFFFFFFFFu;

bool Init() noexcept;

} // namespace zdrv::syscall

extern "C" {

extern uint32_t g_SsnNtDeviceIoControlFile;
extern uint32_t g_SsnNtCreateFile;
extern uint32_t g_SsnNtClose;
extern uint32_t g_SsnNtQuerySystemInformation;

NTSTATUS NTAPI zNtDeviceIoControlFile(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength);

NTSTATUS NTAPI zNtCreateFile(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength);

NTSTATUS NTAPI zNtClose(HANDLE Handle);

NTSTATUS NTAPI zNtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

} // extern "C"
