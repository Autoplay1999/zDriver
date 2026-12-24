#include "header.h"
#include "util.h"
#include "zdrv_ctl_ex.hpp"
#ifndef _ZDRV_VERBOSE
#include "zDriver_res.h"
#else
#include "zDriver_verbose_res.h"
#endif
#include <hamakaze.h>
#pragma auto_inline(off)

bool SyscallInit() noexcept;

//----------------------------------------------------------------//
// IOCTL
//----------------------------------------------------------------//

uint32_t ZDriverEx::GetDriverVersion() noexcept {
    assert(mInitCalled && mInitOK);
    VMP_BEGIN_MUTATION("c3k9P1xQ7mW2vR8nB5tY4hJ6fL0dS9aG2eK8uN3wZ1qX5pM7rV4bC6yT0iO9lH2F");
    OUTPUT_VERSION_IOCTL_CALL output{};
    INPUT_BASE_IOCTL_CALL input{};

    if (!SendIoctl(ZDRV_IOCTL_GET_VERSION, input, output)) {
        ZDRV_TRACE("Failed to Get Driver Version");
        return 0;
    }

    ZDRV_TRACE("GetDriverVersion Success (%u.%u.%u)", ZDRV_VERSION_MAJOR(output.Version), ZDRV_VERSION_MINOR(output.Version), ZDRV_VERSION_PATCH(output.Version));
    VMP_END();
    return output.Version;
}

uint32_t ZDriverEx::GetClientVersion() const noexcept {
    return ZDRV_DRIVER_VERSION;
}

uintptr_t ZDriverEx::GetProcessPEB() noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("UQomHTOMG14iYuv91yId88nSla3jvKCneDa7ccZXgSxB95aU6wjrSYzENc3s4qTN");
    OUTPUT_POINTER_IOCTL_CALL output{};
    INPUT_PROCESS_IOCTL_CALL input{.ProcessId = mProcessID};

    if (!SendIoctl(ZDRV_IOCTL_GET_PROCESS_PEB, input, output)) {
        ZDRV_TRACE("Failed to Get Process PEB");
        return 0;
    }

    ZDRV_TRACE("GetProcessPEB Success");
    VMP_END();
    return output.Pointer;
}

uintptr_t ZDriverEx::GetProcessBase() noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("WPYt3o5ikRol1nA1mSy7BdZ2VUW99uMCf1eof8JwfKQ9GbjjSKBfSvr74s8u29FZ");
    OUTPUT_POINTER_IOCTL_CALL output{};
    INPUT_PROCESS_IOCTL_CALL input{.ProcessId = mProcessID};

    if (!SendIoctl(ZDRV_IOCTL_GET_PROCESS_BASE, input, output)) {
        ZDRV_TRACE("Failed to Get Process Base");
        return 0;
    }

    ZDRV_TRACE("GetProcessBase Success");
    VMP_END();
    return output.Pointer;
}

bool ZDriverEx::ReadProcessMemory(uint64_t address, void* buffer, size_t size) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("aEGo0iDWdC3Xf1uecwdNfAnJtZCMsigeFYGaz1PcfWVWyPOy93yhbJf9tH2OqEyG");
    OUTPUT_READWRITE_IOCTL_CALL output{};
    INPUT_READWRITE_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;
    input.Buffer = (uint64_t)buffer;
    input.Size = size;

    if (!SendIoctl(ZDRV_IOCTL_READ_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Read Process Memory");
        return false;
    }

    if (output.rwBytes != size) {
        ZDRV_TRACE("Failed to Read Process Memory");
        return false;
    }

    ZDRV_TRACE("ReadProcessMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::WriteProcessMemory(uint64_t address, void* buffer, size_t size) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("44JHWrbK233n3AuHr9dKqlfj9MXKfHWVOwQymNPVurkBBMgViW4jVyYKkfHKgfzD");
    OUTPUT_READWRITE_IOCTL_CALL output{};
    INPUT_READWRITE_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;
    input.Buffer = (uint64_t)buffer;
    input.Size = size;

    if (!SendIoctl(ZDRV_IOCTL_WRITE_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Write Process Memory");
        return false;
    }

    if (output.rwBytes != size) {
        ZDRV_TRACE("Failed to Write Process Memory");
        return false;
    }

    ZDRV_TRACE("WriteProcessMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::ProtectVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t& oldProtection) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("mTbXsoJ5iPu3RhqVhRauVYZm0zmOgJlJXVE5psdQPeBTvVsEWFlR2wVFRKO7IiO8");
    OUTPUT_PROTECT_MEMORY_IOCTL_CALL output{};
    INPUT_PROTECT_MEMORY_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;
    input.Size = size;
    input.NewProtection = protection;

    if (!SendIoctl(ZDRV_IOCTL_PROTECT_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Protect Virtual Memory");
        return false;
    }

    address = output.BaseAddress;
    size = output.Size;
    oldProtection = output.OldProtection;
    mLastDrvAPIError.QuadPart = output.Status;
    ZDRV_TRACE("ProtectVirtualMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::AllocVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t allocationType) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("8w2v9w8MPnVFO2QqTYZ3dBkOVr3G5iMSuOk5pBm9HLYtlqNvS5JXwYmVjX4V1nlA");
    OUTPUT_ALLOC_MEMORY_IOCTL_CALL output{};
    INPUT_ALLOC_MEMORY_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;
    input.Size = size;
    input.Protection = protection;
    input.AllocationType = allocationType;

    if (!SendIoctl(ZDRV_IOCTL_ALLOC_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Alloc Virtual Memory");
        return false;
    }

    address = output.BaseAddress;
    size = output.Size;
    ZDRV_TRACE("AllocVirtualMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::FreeVirtualMemory(uint64_t address, size_t size, uint64_t freeType) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("F4pQhO4GkNh1hZLqJdVm9VXk5hkW1z3zYq8uFxvR2vqF8qYc3sYbWvKxT8nQ0rPz");
    OUTPUT_BASE_IOCTL_CALL output{};
    INPUT_FREE_MEMORY_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;
    input.Size = size;
    input.FreeType = freeType;

    if (!SendIoctl(ZDRV_IOCTL_FREE_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Free Virtual Memory");
        return false;
    }

    ZDRV_TRACE("FreeVirtualMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::QueryVirtualMemory(uint64_t address, struct _MEMORY_BASIC_INFORMATION& mbi) noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("X9c1Wz7JqL2hT0yKmN5sVb8dRg3eP4uA6iF1oZ9nC7tB2xH5jD8kM0lQ4wS6rE");
    OUTPUT_QUERY_MEMORY_IOCTL_CALL output{};
    INPUT_QUERY_MEMORY_IOCTL_CALL input{};
    input.ProcessId = mProcessID;
    input.Address = address;

    if (!SendIoctl(ZDRV_IOCTL_QUERY_MEMORY, input, output)) {
        ZDRV_TRACE("Failed to Query Virtual Memory");
        return false;
    }

    mbi = {};
    mbi.BaseAddress = (PVOID)output.BaseAddress;
    mbi.AllocationBase = (PVOID)output.AllocationBase;
    mbi.AllocationProtect = (ULONG)output.AllocationProtect;
    mbi.RegionSize = (SIZE_T)output.RegionSize;
    mbi.Protect = (ULONG)output.Protect;
    mbi.State = (ULONG)output.State;
    mbi.Type = (ULONG)output.Type;
    ZDRV_TRACE("QueryVirtualMemory Success");
    VMP_END();
    return true;
}

bool ZDriverEx::SuspendProcess() noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("ZlT730KL5Sb3VdYicklfj5Td5TZTkR19eYz7laHRgbgp6UUwhDH19oqAKusbdK7J");
    OUTPUT_BASE_IOCTL_CALL output{};
    INPUT_PROCESS_IOCTL_CALL input{.ProcessId = mProcessID};

    if (!SendIoctl(ZDRV_IOCTL_SUSPEND_PROCESS, input, output)) {
        ZDRV_TRACE("Failed to Suspend Process");
        return false;
    }

    ZDRV_TRACE("SuspendProcess Success");
    VMP_END();
    return true;
}

bool ZDriverEx::ResumeProcess() noexcept {
    assert(mInitCalled && mInitOK && mProcessID);
    VMP_BEGIN_MUTATION("zL8yZAmvPpqCm1lPKmbc0tebhEgKibAqTvMeslljGs6pIMBy1fqFIa8gy7N243hj");
    OUTPUT_BASE_IOCTL_CALL output{};
    INPUT_PROCESS_IOCTL_CALL input{.ProcessId = mProcessID};

    if (!SendIoctl(ZDRV_IOCTL_RESUME_PROCESS, input, output)) {
        ZDRV_TRACE("Failed to Resume Process");
        return false;
    }

    ZDRV_TRACE("ResumeProcess Success");
    VMP_END();
    return true;
}

//----------------------------------------------------------------//
// MAIN
//----------------------------------------------------------------//

bool ZDriverEx::_SendIoctl(uint32_t code, void* input, size_t inputSize, void* output, size_t outputSize) noexcept {
    // assert(mIsDriverLoaded);
    VMP_BEGIN_MUTATION("aLBHh5m10Hr52CFcxT4W2e3kMyUUp6Y32Bm8WLg84Gwb2bEa8655l5w566g66p47");

    ((INPUT_BASE_IOCTL_CALL*)input)->Filter = ZDRV_FILTER_CODE;
    ((INPUT_BASE_IOCTL_CALL*)input)->ControlCode = code;

    NTSTATUS status;
    IO_STATUS_BLOCK isb{};

    status = zNtDeviceIoControlFile(
        mDriverHandle, NULL, NULL, NULL,
        &isb, IOCTL_DISK_UPDATE_PROPERTIES,
        input, (ULONG)inputSize,
        output, (ULONG)outputSize);

    if (!NT_SUCCESS(status)) {
        if (status == STATUS_INVALID_DEVICE_REQUEST) {
            ZDRV_TRACE("Driver is not loaded");
            mNeedLoadDriver = true;
        } else
            ZDRV_TRACE("SendIOCTL Failed (%08X)", status);

        return false;
    }

    if (isb.Information != outputSize) {
        ZDRV_TRACE("Invalid Output Buffer Size (%p != %p)", (void*)isb.Information, (void*)outputSize);
        return false;
    }

    mLastDrvAPIError.QuadPart = isb.Status;
    mLastDrvError = ((OUTPUT_BASE_IOCTL_CALL*)output)->DrvError;

    // The IOCTL completed, but the driver may have rejected the request:
    // report that as a failure so callers do not act on a refused operation.
    if (mLastDrvError != ZDRV_ERROR::Success) {
        ZDRV_TRACE("Driver rejected the request (drv error %d)", (int)mLastDrvError);
        return false;
    }

    VMP_END();
    return true;
}

bool ZDriverEx::OpenDriver() noexcept {
    assert(!mIsOpenedDriver);
    VMP_BEGIN_ULTRA("GdkSiLdi3RsJpOKoztwBAfWWzCq1Ywr7NY2ExLc4DZfzAbhbFATDYxcz2nbK0xep");

    // '\\.\ACPI_ROOT_OBJECT'
    std::wstring wsDriverName = util::DecodeString("\xA4\xA4\xD2\xA4\xBF\xBD\xB0\xB7\xA1\xAE\xB1\xB1\xAC\xA1\xB1\xBE\xB6\xBB\xBD\xAC");

    if (!util::OpenFile(mDriverHandle, wsDriverName, false)) {
        return false;
    }

    mIsOpenedDriver = true;
    ZDRV_TRACE("Open Driver Success");
    VMP_END();
    return true;
}

bool ZDriverEx::CloseDriver() noexcept {
    assert(mIsOpenedDriver);
    VMP_BEGIN_MUTATION("TxT8mYjOGMPQ9GbIqSaVZYcJG2WQuQJLhluocZryF24IqtCTmuSmTMBFadWlpRDq");

    if (!NT_SUCCESS(zNtClose(mDriverHandle))) {
        ZDRV_TRACE("Failed to close driver");
        return false;
    }

    mDriverHandle = nullptr;
    mIsOpenedDriver = false;
    ZDRV_TRACE("Close Driver Success");
    VMP_END();
    return true;
}

bool ZDriverEx::LoadDriver() noexcept {
    assert(!mIsDriverLoaded);
    assert(mNeedLoadDriver);
    VMP_BEGIN_ULTRA("n3tK5jUFp4iOUkZlaJTtR6B5a0rm3UXtilmMgqqgW2RIeKmtOTDbKHLxyaEmWSnT");

#if 0
	std::filesystem::path filePath;
	std::wstring tempDir;
	std::string buffer;
	time_t bootTime{};

	if (!util::GetTempDir(tempDir))
		return false;

	// 'F818162B-ED2F-44B3-A351-6CB614374B75.temp'
	std::wstring wsFileName = util::DecodeString("\xBA\xC8\xCF\xC8\xCF\xCA\xCE\xBE\xD3\xBB\xBC\xCE\xBA\xD3\xCC\xCC\xBE\xCD\xD3\xBF\xCD\xCB\xCF\xD3\xCA\xBD\xBE\xCA\xCF\xCC\xCD\xC9\xCC\xBE\xC9\xCB\xD2\x8C\x9B\x93\x90");
	
	filePath = tempDir;
	filePath /= wsFileName;

	if (util::ReadFileToBuffer(filePath.wstring(), buffer)) {
		bootTime = *(time_t*)buffer.data() ^ 0xD1459C873E26A25FULL;

		if (bootTime == util::GetBootTime()) {
			mIsDriverLoaded = true;
			return true;
		}
	}
#endif

    bool isKmciEnabled;

    if (!util::HVCI_KMCI_ENABLED(isKmciEnabled)) {
        ZDRV_TRACE("Failed to check KMCI");
        return false;
    }

    if (isKmciEnabled) {
        auto t = ::CreateThread(nullptr, 0, [](void* p) -> DWORD {
			::MessageBoxW(nullptr, XSW("Memory Integrity ตั้งเป็น Off จากนั้น Restart คอม"), XSW("System"), MB_OK); return 0; }, nullptr, 0, nullptr);

        if (::WaitForSingleObject(t, INFINITE) == WAIT_OBJECT_0) {
            // windowsdefender://coreisolation
            util::OpenURL(util::DecodeString("\x89\x97\x92\x9C\x91\x89\x8D\x9C\x9B\x9A\x9B\x92\x9C\x9B\x8E\xC6\xD1\xD1\x9D\x91\x8E\x9B\x97\x8D\x91\x94\x9F\x8C\x97\x91\x92"));
        }

        ZDRV_TRACE("KMCI is enabled");
        return false;
    }

    std::string drvMem;
    drvMem.resize(RES_ZDRIVER_SIZE);
    // auto pDrvMem = (PBYTE)drvMem.data();
    memcpy(drvMem.data(), RES_ZDRIVER_DATA, RES_ZDRIVER_SIZE);
    std::string_view key = "\x59\x1C\xDC\xA8\x57\xC1\xFB\x60\xAD\x77\x9F\x3E\x15\x24\xCB\x2B\x27\x3F\xE5\x31\x24\xF6\xC9\x05\x11\x8D\x7E\x9F\xC7\x90\x68\xA0";
    std::string_view sig = "\x61\x09\x42\xA3";
    auto decData = zd::encoder::decode(drvMem, key, sig);

#if defined(_ZDRV_VERBOSE) || defined(_DEBUG)
    KDUSetLogCallback([](KDU_LOG_LEVEL level, const char* message) {
        ZDRV_TRACE("[KDU:%d] %s", static_cast<int>(level), message);
    });
#endif

    if (!KDUMapDriverFromMemory(static_cast<ULONG>(mProvider), 1, decData->data(), decData->size(), nullptr, nullptr)) {
        ZDRV_TRACE("Failed to load driver");
        return false;
    }

#if 0
	bootTime = util::GetBootTime() ^ 0xD1459C873E26A25FULL;
	buffer.resize(sizeof(time_t));
	memcpy(buffer.data(), &bootTime, sizeof(time_t));

	if (!util::WriteFileFromBuffer(filePath.wstring(), buffer)) {
		ZDRV_TRACE("Failed to load driver");
		return false;
	}
#endif

    mNeedLoadDriver = false;
    mIsDriverLoaded = true;
    VMP_END();
    return true;
}

bool ZDriverEx::VerifyDriver() noexcept {
    assert(!mIsVerifyDriver);
    VMP_BEGIN_ULTRA("tawGQ1aCYRPkuaUhvpD0G5ThOSR9vHeIY9WQHfnjnF8QUGOIjJLe5NTJsX8GfuLa");
    OUTPUT_VERIFY_IOCTL_CALL ouput{};
    INPUT_VERIFY_IOCTL_CALL input{.UserSignature = ZDRV_VERIFY_CLIENT_SIGNATURE};

    if (!SendIoctl(ZDRV_IOCTL_VERIFY, input, ouput)) {
        return false;
    }

    if (ouput.DrvSignature != ZDRV_VERIFY_DRIVER_SIGNATURE) {
        ZDRV_TRACE("Invalid Driver Signature (%p)", (void*)ouput.DrvSignature);
        return false;
    }

    mIsVerifyDriver = true;
    ZDRV_TRACE("Verify Driver Success");
    VMP_END();
    return true;
}

bool ZDriverEx::Initialize() noexcept {
    assert(!mInitCalled);
    VMP_BEGIN_ULTRA("677642STS0InOjYE46UtTR0wE0UtA01VpNxf40RWbutXxUkL0H10oer0563ert6R");

    if (mInitCalled)
        return mInitOK;

    mInitCalled = true;

    if (!SyscallInit())
        return false;

    if (!OpenDriver())
        return false;

    if (!VerifyDriver()) {
        if (mNeedLoadDriver) {
            if (!LoadDriver())
                return false;

            if (!VerifyDriver())
                return false;
        } else
            return false;
    }

    mInitOK = true;
    VMP_END();
    return true;
}

void ZDriverEx::AttachProcess(uint64_t processId) noexcept {
    mProcessID = processId;
}

void ZDriverEx::SetProvider(uint64_t provider) noexcept {
    mProvider = provider;
}

std::shared_ptr<ZDriver> ZDriver::GetInstance() noexcept {
    VMP_BEGIN_MUTATION("jWi3zY3IMpgDWnaoC8MBSn1A7gXNhOSRCllj4N8XdQnOAW00I0et6fb9baOKPGQY");
    static std::shared_ptr<ZDriverEx> instance;

    if (!instance && !(instance = std::make_shared<ZDriverEx>())) {
        return {};
    }

    VMP_END();
    return instance;
}

ZDriverEx::ZDriverEx() : mInitCalled(), mInitOK(), mIsOpenedDriver(), mIsDriverLoaded(),
                         mIsVerifyDriver(), mProcessID(), mProvider(1), mDriverHandle(),
                         mLastError(), mLastDrvAPIError(), mLastDrvError(), mNeedLoadDriver() {
}

static bool SyscallInit() noexcept {
    VMP_BEGIN_VIRTUALIZATION(__FUNCDNAME__);

    if (!zdrv::syscall::Init()) {
        ZDRV_TRACE("Failed to initialize syscalls");
        return false;
    }

    VMP_END();
    return true;
}