#pragma once
#ifndef __ZDRV_HPP__
#define __ZDRV_HPP__

#include <cstdint>

#ifndef IOCTL_DISK_BASE
#define IOCTL_DISK_BASE FILE_DEVICE_DISK
#define IOCTL_DISK_UPDATE_PROPERTIES CTL_CODE(IOCTL_DISK_BASE, 0x0050, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

#define ZDRV_IOCTL_VERIFY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1101, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_SUSPEND_PROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1102, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_RESUME_PROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1103, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_READ_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1104, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_WRITE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1105, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_PROTECT_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1106, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_GET_PROCESS_PEB CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1107, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_GET_PROCESS_BASE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1108, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_ALLOC_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x1109, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_FREE_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x110A, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_QUERY_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x110B, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define ZDRV_IOCTL_GET_VERSION CTL_CODE(FILE_DEVICE_UNKNOWN, 0x110C, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)

#ifndef ZDRV_MAKE_VERSION
#define ZDRV_MAKE_VERSION(major, minor, patch) (((static_cast<uint32_t>(major) & 0xFFFFu) << 16) | ((static_cast<uint32_t>(minor) & 0xFFu) << 8) | (static_cast<uint32_t>(patch) & 0xFFu))
#define ZDRV_VERSION_MAJOR(ver) (((ver) >> 16) & 0xFFFFu)
#define ZDRV_VERSION_MINOR(ver) (((ver) >> 8) & 0xFFu)
#define ZDRV_VERSION_PATCH(ver) ((ver) & 0xFFu)
#endif

#define ZDRV_DRIVER_VERSION_MAJOR 1
#define ZDRV_DRIVER_VERSION_MINOR 0
#define ZDRV_DRIVER_VERSION_PATCH 0
#define ZDRV_DRIVER_VERSION ZDRV_MAKE_VERSION(ZDRV_DRIVER_VERSION_MAJOR, ZDRV_DRIVER_VERSION_MINOR, ZDRV_DRIVER_VERSION_PATCH)

#define ZDRV_FILTER_CODE 0xC16F31A2ED659EFB
// Bump both signatures whenever the IOCTL structs below change: the driver
// rejects a client built against a different ABI instead of misreading it.
#define ZDRV_VERIFY_CLIENT_SIGNATURE 0xD9BDF4632FB7EACF
#define ZDRV_VERIFY_DRIVER_SIGNATURE 0xAC5D4AF0E31D7BDC

enum class ZDRV_ERROR {
    Success = 0,
    PsLookupProcessByProcessId_Failed,
    PsSuspendProcess_Failed,
    PsResumeProcess_Failed,
    KeReadProcessMemory_Failed,
    KeWriteProcessMemory_Failed,
    KeProtectVirtualMemory_Failed,
    PsGetProcessPeb_Failed,
    PsGetProcessBase_Failed,
    InvalidParameter,
    KeAllocVirtualMemory_Failed,
    KeFreeVirtualMemory_Failed,
    KeQueryVirtualMemory_Failed
};

//----------------------------------------------------------------//
// INPUT
//----------------------------------------------------------------//

struct INPUT_BASE_IOCTL_CALL {
    uint64_t Filter;
    uint64_t ControlCode;
};

struct INPUT_VERIFY_IOCTL_CALL : INPUT_BASE_IOCTL_CALL {
    uint64_t UserSignature;
};

struct INPUT_PROCESS_IOCTL_CALL : INPUT_BASE_IOCTL_CALL {
    uint64_t ProcessId;
};

struct INPUT_MEMORY_IOCTL_CALL : INPUT_PROCESS_IOCTL_CALL {
    uint64_t Address;
    uint64_t Size;
};

struct INPUT_READWRITE_IOCTL_CALL : INPUT_MEMORY_IOCTL_CALL {
    uint64_t Buffer;
};

struct INPUT_PROTECT_MEMORY_IOCTL_CALL : INPUT_MEMORY_IOCTL_CALL {
    uint64_t NewProtection;
};

struct INPUT_ALLOC_MEMORY_IOCTL_CALL : INPUT_MEMORY_IOCTL_CALL {
    uint64_t Protection;
    uint64_t AllocationType;
};

struct INPUT_FREE_MEMORY_IOCTL_CALL : INPUT_MEMORY_IOCTL_CALL {
    uint64_t FreeType;
};

struct INPUT_QUERY_MEMORY_IOCTL_CALL : INPUT_BASE_IOCTL_CALL {
    uint64_t ProcessId;
    uint64_t Address;
};

//----------------------------------------------------------------//
// OUTPUT
//----------------------------------------------------------------//

struct OUTPUT_BASE_IOCTL_CALL {
    ZDRV_ERROR DrvError;
};

struct OUTPUT_VERIFY_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t DrvSignature;
};

struct OUTPUT_VERSION_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint32_t Version;
};

struct OUTPUT_READWRITE_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t rwBytes;
};

struct OUTPUT_POINTER_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t Pointer;
};

struct OUTPUT_PROTECT_MEMORY_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t BaseAddress;
    uint64_t Size;
    uint64_t OldProtection;
    int64_t Status;
};

struct OUTPUT_ALLOC_MEMORY_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t BaseAddress;
    uint64_t Size;
};

struct OUTPUT_QUERY_MEMORY_IOCTL_CALL : OUTPUT_BASE_IOCTL_CALL {
    uint64_t BaseAddress;
    uint64_t AllocationBase;
    uint64_t RegionSize;
    uint64_t AllocationProtect;
    uint64_t Protect;
    uint64_t State;
    uint64_t Type;
};

//----------------------------------------------------------------//

inline void lazy_encode(void* data, size_t size) {
    for (int i = 0; i < size; i++)
        static_cast<uint8_t*>(data)[i] = static_cast<uint8_t>(255 - static_cast<int>(static_cast<uint8_t*>(data)[i]));
}

#endif