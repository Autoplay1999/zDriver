#include "main.h"
#include <zdrv/zdrv.hpp>

DRIVER_INITIALIZE DriverEntry;
#pragma alloc_text(INIT, DriverEntry)
extern "C" void DispatchHook();

PDRIVER_DISPATCH ACPIOriginalDispatch = 0;

// Bytes MASM emits for the DispatchHook stub: add rsp, 8 / mov rax, imm64 / jmp rax.
static const BYTE kDispatchHookStub[] = {0x48, 0x83, 0xC4, 0x08, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
static const BYTE kDispatchHookStubMask[] = {1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1}; // imm64 is patched
static const size_t kDispatchHookImmOffset = 6;

// True when the stub is intact and its imm64 slot still holds the MASM placeholder.
static bool IsDispatchHookStubIntact() {
    const BYTE* stub = (const BYTE*)DispatchHook;

    for (size_t i = 0; i < sizeof(kDispatchHookStub); i++) {
        if (kDispatchHookStubMask[i] && stub[i] != kDispatchHookStub[i])
            return false;
    }

    return *(const uintptr_t*)(stub + kDispatchHookImmOffset) == 0xDEADBEEFCAFEBEEF;
}

// Reject calls that are too short for the structs a case will read or write.
static bool CheckIoCtlBuffers(ULONG inBufLength, ULONG outBufLength, ULONG inSize, ULONG outSize) {
    return inBufLength >= inSize && outBufLength >= outSize;
}

// Reject non-canonical or wrapping user ranges before passing them to the memory APIs.
static bool CheckUserRange(uint64_t address, uint64_t size) {
    const uint64_t kMaxSize = 0x1000000; // 16 MB per request
    uint64_t end = address + size;

    if (!size || size > kMaxSize || end < address)
        return false;

    return end <= (uint64_t)MmUserProbeAddress;
}

// Process ids the driver must never touch: idle and the system process itself.
static bool CheckProcessId(uint64_t processId) {
    return processId > 4;
}

// A non-zero address below the user probe boundary.
static bool IsUserAddress(uint64_t address) {
    return address && address < (uint64_t)MmUserProbeAddress;
}

// Only let callers loosen or tighten to well-formed page protections.
static bool CheckProtection(uint64_t protection) {
    const uint64_t kValid = PAGE_NOACCESS | PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    return protection && !(protection & ~kValid);
}

NTSTATUS CustomDispatch(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION irpSp;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG inBufLength, outBufLength, bytesIO{};
    INPUT_BASE_IOCTL_CALL* inBaseBuffer;

    irpSp = IoGetCurrentIrpStackLocation(irp);
    inBufLength = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    outBufLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    inBaseBuffer = (INPUT_BASE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;

    if (irpSp->Parameters.DeviceIoControl.IoControlCode != IOCTL_DISK_UPDATE_PROPERTIES)
        return ACPIOriginalDispatch(device, irp);

    if (!inBaseBuffer || inBufLength < sizeof(INPUT_BASE_IOCTL_CALL))
        return ACPIOriginalDispatch(device, irp);

    if (inBaseBuffer->Filter != ZDRV_FILTER_CODE)
        return ACPIOriginalDispatch(device, irp);

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
        irp->IoStatus.Information = 0;
        IofCompleteRequest(irp, IO_NO_INCREMENT);
        return STATUS_UNSUCCESSFUL;
    }

    // METHOD_BUFFERED: input and output share SystemBuffer, so each case
    // copies the input fields to locals before zeroing the output struct.
    switch (inBaseBuffer->ControlCode) {
    case ZDRV_IOCTL_VERIFY: {
        TRACE_BEGIN("ZDRV_IOCTL_VERIFY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_VERIFY_IOCTL_CALL), sizeof(OUTPUT_VERIFY_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_VERIFY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t userSignature = inUserBuffer->UserSignature;
        auto outUserBuffer = (OUTPUT_VERIFY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        // Rejects accidental callers only: the constant ships in the client
        // binary, so this is not authentication.
        if (userSignature != ZDRV_VERIFY_CLIENT_SIGNATURE) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            status = STATUS_ACCESS_DENIED;
            bytesIO = sizeof(OUTPUT_VERIFY_IOCTL_CALL);
            break;
        }

        outUserBuffer->DrvSignature = ZDRV_VERIFY_DRIVER_SIGNATURE;
        bytesIO = sizeof(OUTPUT_VERIFY_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_GET_VERSION: {
        TRACE_BEGIN("ZDRV_IOCTL_GET_VERSION");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_BASE_IOCTL_CALL), sizeof(OUTPUT_VERSION_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto outUserBuffer = (OUTPUT_VERSION_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};
        outUserBuffer->Version = ZDRV_DRIVER_VERSION;
        bytesIO = sizeof(OUTPUT_VERSION_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_GET_PROCESS_PEB: {
        TRACE_BEGIN("ZDRV_IOCTL_GET_PROCESS_PEB");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_PROCESS_IOCTL_CALL), sizeof(OUTPUT_POINTER_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_PROCESS_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        auto outUserBuffer = (OUTPUT_POINTER_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);

        if (!CheckProcessId(processId)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_POINTER_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            outUserBuffer->Pointer = (uint64_t)PsGetProcessPeb(targetProcess);

            if (!outUserBuffer->Pointer) {
                outUserBuffer->DrvError = ZDRV_ERROR::PsGetProcessPeb_Failed;
            }

            DEBUG("PsGetProcessPeb: %p", outUserBuffer->Pointer);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_POINTER_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_GET_PROCESS_BASE: {
        TRACE_BEGIN("ZDRV_IOCTL_GET_PROCESS_BASE");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_PROCESS_IOCTL_CALL), sizeof(OUTPUT_POINTER_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_PROCESS_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        auto outUserBuffer = (OUTPUT_POINTER_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);

        if (!CheckProcessId(processId)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_POINTER_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            outUserBuffer->Pointer = (uint64_t)PsGetProcessSectionBaseAddress(targetProcess);

            if (!outUserBuffer->Pointer) {
                outUserBuffer->DrvError = ZDRV_ERROR::PsGetProcessBase_Failed;
            }

            DEBUG("PsGetProcessSectionBaseAddress: %p", outUserBuffer->Pointer);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_POINTER_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_READ_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_READ_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_READWRITE_IOCTL_CALL), sizeof(OUTPUT_READWRITE_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_READWRITE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        uint64_t size = inUserBuffer->Size;
        uint64_t buffer = inUserBuffer->Buffer;
        auto outUserBuffer = (OUTPUT_READWRITE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);
        DEBUG("Address  : %p", address);
        DEBUG("Size     : %p", size);
        DEBUG("Buffer   : %p", buffer);

        if (!CheckProcessId(processId) || !CheckUserRange(address, size) || !CheckUserRange(buffer, size)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_READWRITE_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            uint64_t rwSize = size;
            status = KeReadProcessMemory(targetProcess, (PVOID)address, (PVOID)buffer, &rwSize);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeReadProcessMemory_Failed;
            }

            outUserBuffer->rwBytes = rwSize;
            DEBUG("KeReadProcessMemory: %p, rwSize: %p", status, rwSize);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_READWRITE_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_WRITE_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_WRITE_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_READWRITE_IOCTL_CALL), sizeof(OUTPUT_READWRITE_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_READWRITE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        uint64_t size = inUserBuffer->Size;
        uint64_t buffer = inUserBuffer->Buffer;
        auto outUserBuffer = (OUTPUT_READWRITE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);
        DEBUG("Address  : %p", address);
        DEBUG("Size     : %p", size);
        DEBUG("Buffer   : %p", buffer);

        if (!CheckProcessId(processId) || !CheckUserRange(address, size) || !CheckUserRange(buffer, size)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_READWRITE_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            uint64_t rwSize = size;
            status = KeWriteProcessMemory(targetProcess, (PVOID)address, (PVOID)buffer, &rwSize);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeWriteProcessMemory_Failed;
            }

            outUserBuffer->rwBytes = rwSize;
            DEBUG("KeWriteProcessMemory: %p, rwSize: %p", status, rwSize);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_READWRITE_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_PROTECT_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_PROTECT_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_PROTECT_MEMORY_IOCTL_CALL), sizeof(OUTPUT_PROTECT_MEMORY_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_PROTECT_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        uint64_t size = inUserBuffer->Size;
        uint64_t newProtection = inUserBuffer->NewProtection;
        auto outUserBuffer = (OUTPUT_PROTECT_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId     : %p", processId);
        DEBUG("Address       : %p", address);
        DEBUG("Size          : %p", size);
        DEBUG("NewProtection : %p", newProtection);

        if (!CheckProcessId(processId) || !CheckUserRange(address, size) || !CheckProtection(newProtection)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_PROTECT_MEMORY_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            KAPC_STATE apcState;
            ULONG oldProtection = 0;
            void* Address = (void*)address;
            SIZE_T rwSize = (SIZE_T)size;

            KeStackAttachProcess(targetProcess, &apcState);
            status = ZwProtectVirtualMemory(ZwCurrentProcess(), &Address, &rwSize, (ULONG)newProtection, &oldProtection);
            KeUnstackDetachProcess(&apcState);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeProtectVirtualMemory_Failed;
                Address = (void*)address;
                rwSize = (SIZE_T)size;
            }

            outUserBuffer->BaseAddress = (uint64_t)Address;
            outUserBuffer->Size = rwSize;
            outUserBuffer->Status = status;

            if (NT_SUCCESS(status))
                outUserBuffer->OldProtection = oldProtection;

            DEBUG("ZwProtectVirtualMemory: %p, BaseAddress: %p, Size: %p, OldProtection: %p", status, Address, rwSize, oldProtection);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_PROTECT_MEMORY_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_SUSPEND_PROCESS: {
        TRACE_BEGIN("ZDRV_IOCTL_SUSPEND_PROCESS");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_PROCESS_IOCTL_CALL), sizeof(OUTPUT_BASE_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_PROCESS_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        auto outUserBuffer = (OUTPUT_BASE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);

        if (!CheckProcessId(processId)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            status = PsSuspendProcess(targetProcess);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::PsSuspendProcess_Failed;
            }

            DEBUG("PsSuspendProcess: %p", status);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_RESUME_PROCESS: {
        TRACE_BEGIN("ZDRV_IOCTL_RESUME_PROCESS");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_PROCESS_IOCTL_CALL), sizeof(OUTPUT_BASE_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_PROCESS_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        auto outUserBuffer = (OUTPUT_BASE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);

        if (!CheckProcessId(processId)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            status = PsResumeProcess(targetProcess);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::PsResumeProcess_Failed;
            }

            DEBUG("PsResumeProcess: %p", status);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_ALLOC_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_ALLOC_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_ALLOC_MEMORY_IOCTL_CALL), sizeof(OUTPUT_ALLOC_MEMORY_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_ALLOC_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        uint64_t size = inUserBuffer->Size;
        uint64_t protection = inUserBuffer->Protection;
        uint64_t allocationType = inUserBuffer->AllocationType;
        auto outUserBuffer = (OUTPUT_ALLOC_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);
        DEBUG("Address  : %p", address);
        DEBUG("Size     : %p", size);
        DEBUG("Protect  : %p", protection);
        DEBUG("Type     : %p", allocationType);

        // Address is the requested base and may be zero (let the kernel pick);
        // the size is always bounded.
        if (!CheckProcessId(processId) || !CheckUserRange(address, size) || !CheckProtection(protection) || (allocationType & ~(uint64_t)(MEM_COMMIT | MEM_RESERVE)) || !(allocationType & (MEM_COMMIT | MEM_RESERVE))) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_ALLOC_MEMORY_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            KAPC_STATE apcState;
            PVOID baseAddress = (PVOID)address;
            SIZE_T regionSize = (SIZE_T)size;

            KeStackAttachProcess(targetProcess, &apcState);
            status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &baseAddress, 0, &regionSize, (ULONG)allocationType, (ULONG)protection);
            KeUnstackDetachProcess(&apcState);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeAllocVirtualMemory_Failed;
            } else {
                outUserBuffer->BaseAddress = (uint64_t)baseAddress;
                outUserBuffer->Size = regionSize;
            }

            DEBUG("ZwAllocateVirtualMemory: %p, BaseAddress: %p, Size: %p", status, baseAddress, regionSize);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_ALLOC_MEMORY_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_FREE_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_FREE_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_FREE_MEMORY_IOCTL_CALL), sizeof(OUTPUT_BASE_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_FREE_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        uint64_t size = inUserBuffer->Size;
        uint64_t freeType = inUserBuffer->FreeType;
        auto outUserBuffer = (OUTPUT_BASE_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);
        DEBUG("Address  : %p", address);
        DEBUG("Size     : %p", size);
        DEBUG("FreeType : %p", freeType);

        // MEM_RELEASE takes a zero size, so a zero size is legal here; a
        // non-zero one must be a valid user range.
        if (!CheckProcessId(processId) || !IsUserAddress(address) || (size && !CheckUserRange(address, size)) || (freeType != MEM_DECOMMIT && freeType != MEM_RELEASE)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            KAPC_STATE apcState;
            PVOID baseAddress = (PVOID)address;
            SIZE_T regionSize = (SIZE_T)size;

            KeStackAttachProcess(targetProcess, &apcState);
            status = ZwFreeVirtualMemory(ZwCurrentProcess(), &baseAddress, &regionSize, (ULONG)freeType);
            KeUnstackDetachProcess(&apcState);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeFreeVirtualMemory_Failed;
            }

            DEBUG("ZwFreeVirtualMemory: %p", status);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_BASE_IOCTL_CALL);
        TRACE_END();
        break;
    }
    case ZDRV_IOCTL_QUERY_MEMORY: {
        TRACE_BEGIN("ZDRV_IOCTL_QUERY_MEMORY");

        if (!CheckIoCtlBuffers(inBufLength, outBufLength, sizeof(INPUT_QUERY_MEMORY_IOCTL_CALL), sizeof(OUTPUT_QUERY_MEMORY_IOCTL_CALL))) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        auto inUserBuffer = (INPUT_QUERY_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        uint64_t processId = inUserBuffer->ProcessId;
        uint64_t address = inUserBuffer->Address;
        auto outUserBuffer = (OUTPUT_QUERY_MEMORY_IOCTL_CALL*)irp->AssociatedIrp.SystemBuffer;
        *outUserBuffer = {};

        DEBUG("ProcessId: %p", processId);
        DEBUG("Address  : %p", address);

        // Only the region base is needed from a single address.
        if (!CheckProcessId(processId) || !IsUserAddress(address)) {
            outUserBuffer->DrvError = ZDRV_ERROR::InvalidParameter;
            bytesIO = sizeof(OUTPUT_QUERY_MEMORY_IOCTL_CALL);
            break;
        }

        PEPROCESS targetProcess = 0;
        status = PsLookupProcessByProcessId((HANDLE)processId, &targetProcess);

        if (NT_SUCCESS(status)) {
            KAPC_STATE apcState;
            MEMORY_BASIC_INFORMATION mbi{};

            KeStackAttachProcess(targetProcess, &apcState);
            status = ZwQueryVirtualMemory(ZwCurrentProcess(), (PVOID)address, MemoryBasicInformation, &mbi, sizeof(mbi), 0);
            KeUnstackDetachProcess(&apcState);

            if (!NT_SUCCESS(status)) {
                outUserBuffer->DrvError = ZDRV_ERROR::KeQueryVirtualMemory_Failed;
            } else {
                outUserBuffer->BaseAddress = (uint64_t)mbi.BaseAddress;
                outUserBuffer->AllocationBase = (uint64_t)mbi.AllocationBase;
                outUserBuffer->RegionSize = mbi.RegionSize;
                outUserBuffer->AllocationProtect = mbi.AllocationProtect;
                outUserBuffer->Protect = mbi.Protect;
                outUserBuffer->State = mbi.State;
                outUserBuffer->Type = mbi.Type;
            }

            DEBUG("ZwQueryVirtualMemory: %p", status);
            ObfDereferenceObject(targetProcess);
        } else {
            TRACE("PsLookupProcessByProcessId Failed");
            outUserBuffer->DrvError = ZDRV_ERROR::PsLookupProcessByProcessId_Failed;
        }

        bytesIO = sizeof(OUTPUT_QUERY_MEMORY_IOCTL_CALL);
        TRACE_END();
        break;
    }
    default:
        TRACE_BEGIN("IOCTL_ZDRV_INVALID");
        bytesIO = 0;
        status = STATUS_INVALID_DEVICE_REQUEST;
        TRACE_END();
        break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytesIO;
    IofCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS DriverEntry(_In_ struct _DRIVER_OBJECT* DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    TRACE_BEGIN(__FUNCTION__);
    // RetrieveMmUnloadedDriversData();
    // ClearPiDDBCacheTable();
    // UNICODE_STRING iqvw64e = RTL_CONSTANT_STRING(L"iqvw64e.sys");
    // ClearMmUnloadedDrivers(&iqvw64e, true);

    PDRIVER_OBJECT ACPIDriverObject = nullptr;
    UNICODE_STRING DriverObjectName = RTL_CONSTANT_STRING(L"\\Driver\\ACPI");
    auto status = ObReferenceObjectByName(&DriverObjectName, OBJ_CASE_INSENSITIVE, 0, 0, *IoDriverObjectType, KernelMode, 0, (PVOID*)&ACPIDriverObject);

    if (NT_SUCCESS(status) && ACPIDriverObject) {
        if (!IsDispatchHookStubIntact()) {
            TRACE("DispatchHook stub is not intact; refusing to patch.");
            ObfDereferenceObject(ACPIDriverObject);
            TRACE_END();
            return STATUS_REVISION_MISMATCH;
        }

        PDRIVER_DISPATCH currentDispatch = ACPIDriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];
        uintptr_t DispatchHookAddr = (uintptr_t)DispatchHook;
        // uintptr_t TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8D\x45\x4F\x4C\x89\x00\x24\x28\x48\x89\x00\x24\x20", "xxxxxx?xxxx?xx"); // 48 8D 45 4F 4C 89 ?? 24 28 48 89 ?? 24 20
        auto TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8B\x05\x00\x00\x00\x00\xFF\x15\x00\x00\x00\x00\x41\xB9\x05\x00\x00\x00", "xxx????xx????xxxxxx"); // 48 8B 05 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 41 B9 05 00 00 00

        if (!TraceMessageHookInst) {
            TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8B\x05\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x90\x41\xB9\x05\x00\x00\x00", "xxx????x????xxxxxxx"); // 48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 41 B9 05 00 00 00
        }

        if (!TraceMessageHookInst) {
            TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8B\x05\x00\x00\x00\x00\xFF\x15\x00\x00\x00\x00\xB9\x05\x00\x00\x00", "xxx????xx????xxxxx"); // 48 8B 05 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? B9 05 00 00 00 (Win11 23H2 22631.5335)
        }

        if (!TraceMessageHookInst) {
            TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8B\x05\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x90\xB9\x05\x00\x00\x00", "xxx????x????xxxxxx"); // 48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 B9 05 00 00 00 (Win11 23H2 22631.5335)
        }

        if (!TraceMessageHookInst) {
            TraceMessageHookInst = FindPatternInKernelSection(".TEXT", (uintptr_t)ACPIDriverObject->DriverStart, (BYTE*)"\x48\x8B\x05\x00\x00\x00\x00\xE8\x00\x00\x00\x00\xB9\x05\x00\x00\x00", "xxx????x????xxxxx"); // 48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? B9 05 00 00 00 (Win11 24H2 26100.1742)
        }

        // Publish in dependency order: the stub first (it is not reachable
        // until the WPP pointer points at it), then the WPP pointer, then the
        // dispatch table. Every check happens before the first write.
        if (TraceMessageHookInst) {
            if (currentDispatch == (PDRIVER_DISPATCH)TraceMessageHookInst) {
                TRACE("ACPI IRP_MJ_DEVICE_CONTROL is already hooked at %p; refusing to re-hook.", (void*)TraceMessageHookInst);
                ObfDereferenceObject(ACPIDriverObject);
                TRACE_END();
                return STATUS_OBJECT_NAME_COLLISION;
            }

            uintptr_t pfnWppTraceMessagePtr = (uintptr_t)ResolveRelativeAddress((PVOID)TraceMessageHookInst, 3, 7);
            uintptr_t acpiStart = (uintptr_t)ACPIDriverObject->DriverStart;
            uintptr_t acpiEnd = acpiStart + ACPIDriverObject->DriverSize;
            uintptr_t originalWppTraceMessage = pfnWppTraceMessagePtr ? *(uintptr_t*)pfnWppTraceMessagePtr : 0;

            // The slot must hold a canonical kernel address, not our stub
            // already, and sit inside the ACPI image: otherwise the pattern
            // matched something that is not the WPP TraceMessage pointer.
            if (!pfnWppTraceMessagePtr || pfnWppTraceMessagePtr < acpiStart || pfnWppTraceMessagePtr >= acpiEnd || (originalWppTraceMessage >> 48) != 0xFFFF || originalWppTraceMessage == DispatchHookAddr) {
                TRACE("WPP TraceMessage pointer rejected: slot %p holds %p", (void*)pfnWppTraceMessagePtr, (void*)originalWppTraceMessage);
            } else {
                TRACE("pfnWppTraceMessagePtr: %p -> %p", pfnWppTraceMessagePtr, originalWppTraceMessage);
                ACPIOriginalDispatch = currentDispatch;
                KeMemoryBarrier();
                *(uintptr_t*)(DispatchHookAddr + kDispatchHookImmOffset) = (uintptr_t)CustomDispatch;
                KeMemoryBarrier();
                *(uintptr_t*)pfnWppTraceMessagePtr = DispatchHookAddr;
                KeMemoryBarrier();
                ACPIDriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PDRIVER_DISPATCH)TraceMessageHookInst;
                KeMemoryBarrier();
            }
        } else {
            TRACE("Failed to find WPP TraceMessage hook instruction.");
        }

        ObfDereferenceObject(ACPIDriverObject);
    } else {
        TRACE("Failed to reference ACPI driver object.");
    }

    TRACE_END();
    return 0;
}
