#include "syscall.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

extern "C" {
uint32_t g_SsnNtDeviceIoControlFile = zdrv::syscall::kInvalidSsn;
uint32_t g_SsnNtCreateFile = zdrv::syscall::kInvalidSsn;
uint32_t g_SsnNtClose = zdrv::syscall::kInvalidSsn;
uint32_t g_SsnNtQuerySystemInformation = zdrv::syscall::kInvalidSsn;
}

namespace zdrv::syscall {

namespace {

struct ZwExport {
    uint32_t rva;
    const char* name;
};

bool TryReadStubSsn(const uint8_t* base, uint32_t imageSize, uint32_t rva, uint32_t& outSsn) noexcept {
    if (rva > imageSize || imageSize - rva < 8)
        return false;

    const uint8_t* p = base + rva;
    // Standard x64 ntdll stub: 4C 8B D1 B8 <ssn_lo> <ssn_hi> 00 00 (mov r10, rcx; mov eax, imm32)
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8 && p[6] == 0x00 && p[7] == 0x00) {
        outSsn = static_cast<uint32_t>(p[4]) | (static_cast<uint32_t>(p[5]) << 8);
        return true;
    }

    return false;
}

uint32_t ResolveZwSsn(const uint8_t* base, uint32_t imageSize, const std::vector<ZwExport>& sortedZw, const char* targetName) noexcept {
    for (size_t i = 0; i < sortedZw.size(); ++i) {
        if (std::strcmp(sortedZw[i].name, targetName) != 0)
            continue;

        uint32_t stubSsn = kInvalidSsn;
        if (TryReadStubSsn(base, imageSize, sortedZw[i].rva, stubSsn))
            return stubSsn;

        // Stub is hooked/patched: walk outward to the nearest clean Zw* neighbor
        // in RVA order and derive the SSN from its stub (Halo's Gate).
        for (size_t delta = 1; delta < sortedZw.size(); ++delta) {
            if (i >= delta) {
                uint32_t neighborSsn = kInvalidSsn;
                if (TryReadStubSsn(base, imageSize, sortedZw[i - delta].rva, neighborSsn))
                    return neighborSsn + static_cast<uint32_t>(delta);
            }
            if (i + delta < sortedZw.size()) {
                uint32_t neighborSsn = kInvalidSsn;
                if (TryReadStubSsn(base, imageSize, sortedZw[i + delta].rva, neighborSsn) && neighborSsn >= delta)
                    return neighborSsn - static_cast<uint32_t>(delta);
            }
        }

        // Last resort if every stub is patched: use ascending RVA rank.
        return static_cast<uint32_t>(i);
    }
    return kInvalidSsn;
}

} // namespace

bool Init() noexcept {
    if (g_SsnNtDeviceIoControlFile != kInvalidSsn &&
        g_SsnNtCreateFile != kInvalidSsn &&
        g_SsnNtClose != kInvalidSsn &&
        g_SsnNtQuerySystemInformation != kInvalidSsn) {
        return true;
    }

    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return false;

    const auto* base = reinterpret_cast<const uint8_t*>(ntdll);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000)
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    const uint32_t imageSize = nt->OptionalHeader.SizeOfImage;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return false;

    const auto& expDirEntry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDirEntry.VirtualAddress == 0 || expDirEntry.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        expDirEntry.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > imageSize) {
        return false;
    }

    const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDirEntry.VirtualAddress);
    if (expDir->NumberOfNames == 0 || expDir->NumberOfFunctions == 0)
        return false;

    if (expDir->AddressOfNames + expDir->NumberOfNames * sizeof(uint32_t) > imageSize ||
        expDir->AddressOfNameOrdinals + expDir->NumberOfNames * sizeof(uint16_t) > imageSize ||
        expDir->AddressOfFunctions + expDir->NumberOfFunctions * sizeof(uint32_t) > imageSize) {
        return false;
    }

    const auto* names = reinterpret_cast<const uint32_t*>(base + expDir->AddressOfNames);
    const auto* ordinals = reinterpret_cast<const uint16_t*>(base + expDir->AddressOfNameOrdinals);
    const auto* functions = reinterpret_cast<const uint32_t*>(base + expDir->AddressOfFunctions);

    std::vector<ZwExport> zwExports;
    zwExports.reserve(512);

    const uint32_t expStart = expDirEntry.VirtualAddress;
    const uint32_t expEnd = expStart + expDirEntry.Size;

    for (uint32_t i = 0; i < expDir->NumberOfNames; ++i) {
        const uint32_t nameRva = names[i];
        if (nameRva == 0 || nameRva > imageSize || imageSize - nameRva < 3)
            continue;

        const char* name = reinterpret_cast<const char*>(base + nameRva);
        if (name[0] != 'Z' || name[1] != 'w')
            continue;

        const uint16_t ord = ordinals[i];
        if (ord >= expDir->NumberOfFunctions)
            continue;

        const uint32_t funcRva = functions[ord];
        if (funcRva == 0 || funcRva >= imageSize)
            continue;
        // Skip forwarded exports.
        if (funcRva >= expStart && funcRva < expEnd)
            continue;

        zwExports.push_back({funcRva, name});
    }

    if (zwExports.empty())
        return false;

    std::sort(zwExports.begin(), zwExports.end(), [](const ZwExport& a, const ZwExport& b) {
        return a.rva < b.rva;
    });

    const uint32_t ssnIoctl = ResolveZwSsn(base, imageSize, zwExports, "ZwDeviceIoControlFile");
    const uint32_t ssnCreate = ResolveZwSsn(base, imageSize, zwExports, "ZwCreateFile");
    const uint32_t ssnClose = ResolveZwSsn(base, imageSize, zwExports, "ZwClose");
    const uint32_t ssnQuerySys = ResolveZwSsn(base, imageSize, zwExports, "ZwQuerySystemInformation");

    if (ssnIoctl == kInvalidSsn || ssnCreate == kInvalidSsn || ssnClose == kInvalidSsn || ssnQuerySys == kInvalidSsn)
        return false;

    g_SsnNtDeviceIoControlFile = ssnIoctl;
    g_SsnNtCreateFile = ssnCreate;
    g_SsnNtClose = ssnClose;
    g_SsnNtQuerySystemInformation = ssnQuerySys;
    return true;
}

} // namespace zdrv::syscall
