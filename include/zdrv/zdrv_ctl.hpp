#pragma once
#ifndef __ZDRV_CTL_H__
#define __ZDRV_CTL_H__

#pragma comment(lib, "ntdll.lib")

#include <cstdint>
#include <memory>

#ifndef ZDRV_MAKE_VERSION
#define ZDRV_MAKE_VERSION(major, minor, patch) (((static_cast<uint32_t>(major) & 0xFFFFu) << 16) | ((static_cast<uint32_t>(minor) & 0xFFu) << 8) | (static_cast<uint32_t>(patch) & 0xFFu))
#define ZDRV_VERSION_MAJOR(ver) (((ver) >> 16) & 0xFFFFu)
#define ZDRV_VERSION_MINOR(ver) (((ver) >> 8) & 0xFFu)
#define ZDRV_VERSION_PATCH(ver) ((ver) & 0xFFu)
#endif

class ZDriver {
    ZDriver(const ZDriver&) = delete;
    ZDriver& operator=(const ZDriver&) = delete;
    ZDriver(ZDriver&&) = delete;
    ZDriver& operator=(ZDriver&&) = delete;

  public:
    ZDriver() = default;
    ~ZDriver() = default;

    static std::shared_ptr<ZDriver> GetInstance() noexcept;

  public:
    virtual bool Initialize() noexcept = 0;
    virtual uint32_t GetDriverVersion() noexcept = 0;
    virtual uint32_t GetClientVersion() const noexcept = 0;
    virtual void AttachProcess(uint64_t processId) noexcept = 0;
    virtual void SetProvider(uint64_t provider) noexcept = 0;

    virtual uintptr_t GetProcessPEB() noexcept = 0;
    virtual uintptr_t GetProcessBase() noexcept = 0;
    virtual bool ReadProcessMemory(uint64_t address, void* buffer, size_t size) noexcept = 0;
    virtual bool WriteProcessMemory(uint64_t address, void* buffer, size_t size) noexcept = 0;
    virtual bool ProtectVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t& oldProtection) noexcept = 0;
    virtual bool AllocVirtualMemory(uint64_t& address, size_t& size, uint64_t protection, uint64_t allocationType) noexcept = 0;
    virtual bool FreeVirtualMemory(uint64_t address, size_t size, uint64_t freeType) noexcept = 0;
    virtual bool QueryVirtualMemory(uint64_t address, struct _MEMORY_BASIC_INFORMATION& mbi) noexcept = 0;
    virtual bool SuspendProcess() noexcept = 0;
    virtual bool ResumeProcess() noexcept = 0;

    // Error from the last IOCTL, for callers that want to tell failures apart.
    virtual int GetLastDrvError() const noexcept = 0;
    virtual int64_t GetLastDrvStatus() const noexcept = 0;
};

#endif