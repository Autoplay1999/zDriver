#pragma once
#include <zdrv/zdrv.hpp>
#include <zdrv/zdrv_ctl.hpp>

class ZDriverEx : public ZDriver {
    bool OpenDriver() noexcept;
    bool CloseDriver() noexcept;
    bool LoadDriver() noexcept;
    bool VerifyDriver() noexcept;
    bool _SendIoctl(uint32_t code, void* input, size_t inputSize, void* output, size_t outputSize) noexcept;

    template <typename IP = INPUT_BASE_IOCTL_CALL, typename OP = OUTPUT_BASE_IOCTL_CALL>
    bool SendIoctl(uint32_t code, IP& input, OP& output) noexcept {
        return _SendIoctl(code, &input, sizeof(input), &output, sizeof(output));
    }

  public:
    ZDriverEx();

  public:
    virtual bool Initialize() noexcept override;
    virtual uint32_t GetDriverVersion() noexcept override;
    virtual uint32_t GetClientVersion() const noexcept override;
    virtual void AttachProcess(uint64_t processId) noexcept;
    virtual void SetProvider(uint64_t provider) noexcept;

    virtual uintptr_t GetProcessPEB() noexcept override;
    virtual uintptr_t GetProcessBase() noexcept override;
    virtual bool ReadProcessMemory(uint64_t address, void* buffer, size_t size) noexcept override;
    virtual bool WriteProcessMemory(uint64_t address, void* buffer, size_t size) noexcept override;
    virtual bool ProtectVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t& oldProtection) noexcept override;
    virtual bool AllocVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t allocationType) noexcept override;
    virtual bool FreeVirtualMemory(uint64_t address, size_t size, uint64_t freeType) noexcept override;
    virtual bool QueryVirtualMemory(uint64_t address, struct _MEMORY_BASIC_INFORMATION& mbi) noexcept override;
    virtual bool SuspendProcess() noexcept override;
    virtual bool ResumeProcess() noexcept override;

    virtual int GetLastDrvError() const noexcept override {
        return (int)mLastDrvError;
    }

    virtual int64_t GetLastDrvStatus() const noexcept override {
        return mLastDrvAPIError.QuadPart;
    }

  private:
    bool mInitCalled, mInitOK, mIsOpenedDriver, mIsDriverLoaded, mIsVerifyDriver, mNeedLoadDriver;
    uint64_t mProcessID, mProvider;
    HANDLE mDriverHandle;
    LARGE_INTEGER mLastError, mLastDrvAPIError;
    ZDRV_ERROR mLastDrvError;
};