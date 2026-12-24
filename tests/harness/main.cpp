#include <windows.h>
#include <tlhelp32.h>
#include <crtdbg.h>
#include <cstdio>
#include <cstring>
#include <string>

#include <zdrv/zdrv_ctl.hpp>

DWORD GetProcessIdByName(const std::wstring& processName);

int main() {
    _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_LEAK_CHECK_DF);
    auto drv = ZDriver::GetInstance();

    if (!drv->Initialize()) {
        printf(">>> Initialize failed!\n");
        system("pause");
        return 1;
    }

    uint32_t drvVer = drv->GetDriverVersion();
    uint32_t cliVer = drv->GetClientVersion();
    printf(">>> Version: driver=%u.%u.%u client=%u.%u.%u\n", ZDRV_VERSION_MAJOR(drvVer), ZDRV_VERSION_MINOR(drvVer), ZDRV_VERSION_PATCH(drvVer), ZDRV_VERSION_MAJOR(cliVer), ZDRV_VERSION_MINOR(cliVer), ZDRV_VERSION_PATCH(cliVer));
    if (drvVer != cliVer) {
        printf(">>> Driver/client version mismatch!\n");
        system("pause");
        return 1;
    }

    DWORD pid{};
    while (!(pid = GetProcessIdByName(L"Notepad.exe")))
        Sleep(1000);

    drv->AttachProcess(pid);

    auto processBase = drv->GetProcessBase();
    printf(">>> ProcessBase: %p\n", (void*)processBase);

    auto processPEB = drv->GetProcessPEB();
    printf(">>> processPEB: %p\n", (void*)processPEB);

    char peHeader[0x1000];
    if (!drv->ReadProcessMemory(processBase, peHeader, 0x1000)) {
        printf(">>> ReadProcessMemory failed!\n");
        system("pause");
        return 2;
    }

    printf(">>> PEHeader: %p\n", (void*)*(uintptr_t*)peHeader);

    if (!drv->SuspendProcess()) {
        printf(">>> SuspendProcess failed!\n");
        system("pause");
        return 3;
    }

    printf(">>> Suspend!\n");

    if (!drv->ResumeProcess()) {
        printf(">>> ResumeProcess failed!\n");
        system("pause");
        return 4;
    }

    printf(">>> Resume!\n");

    // Write/Protect round-trip on a buffer allocated in the target.
    HANDLE hTarget = OpenProcess(PROCESS_VM_OPERATION, FALSE, pid);
    if (!hTarget) {
        printf(">>> OpenProcess failed!\n");
        system("pause");
        return 5;
    }

    void* remote = VirtualAllocEx(hTarget, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        printf(">>> VirtualAllocEx failed!\n");
        system("pause");
        return 6;
    }

    uint8_t pattern[16];
    for (int i = 0; i < (int)sizeof(pattern); ++i)
        pattern[i] = (uint8_t)(0xA5 ^ i);

    if (!drv->WriteProcessMemory((uint64_t)remote, pattern, sizeof(pattern))) {
        printf(">>> WriteProcessMemory failed!\n");
        system("pause");
        return 7;
    }

    uint8_t back[16]{};
    if (!drv->ReadProcessMemory((uint64_t)remote, back, sizeof(back))) {
        printf(">>> ReadProcessMemory (verify) failed!\n");
        system("pause");
        return 8;
    }

    if (memcmp(pattern, back, sizeof(pattern)) != 0) {
        printf(">>> Write/Read mismatch!\n");
        system("pause");
        return 9;
    }

    printf(">>> Write+Read verified\n");

    uint64_t protAddr = (uint64_t)remote;
    size_t protSize = 0x1000;
    uint64_t oldProt = 0;
    if (!drv->ProtectVirtualMemory(protAddr, protSize, PAGE_EXECUTE_READWRITE, oldProt)) {
        printf(">>> ProtectVirtualMemory failed! (drv error %d)\n", drv->GetLastDrvError());
        system("pause");
        return 10;
    }

    if (oldProt != PAGE_READWRITE) {
        printf(">>> ProtectVirtualMemory oldProtection mismatch: %llx (drv error %d, status %08llX)\n", (unsigned long long)oldProt, drv->GetLastDrvError(), (unsigned long long)drv->GetLastDrvStatus());
        system("pause");
        return 11;
    }

    printf(">>> Protect verified (old=%llx)\n", (unsigned long long)oldProt);

    VirtualFreeEx(hTarget, remote, 0, MEM_RELEASE);
    CloseHandle(hTarget);

    // Alloc/Query/Free through the driver only (no handle to the target).
    uint64_t allocAddr = 0;
    size_t allocSize = 0x2000;
    if (!drv->AllocVirtualMemory(allocAddr, allocSize, PAGE_READWRITE, MEM_COMMIT | MEM_RESERVE)) {
        printf(">>> AllocVirtualMemory failed! (drv error %d)\n", drv->GetLastDrvError());
        system("pause");
        return 12;
    }

    printf(">>> Alloc verified (addr=%llx, size=%llx)\n", (unsigned long long)allocAddr, (unsigned long long)allocSize);

    MEMORY_BASIC_INFORMATION mbi{};
    if (!drv->QueryVirtualMemory(allocAddr, mbi)) {
        printf(">>> QueryVirtualMemory failed!\n");
        system("pause");
        return 13;
    }

    if (mbi.BaseAddress != (void*)allocAddr || mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE) {
        printf(">>> QueryVirtualMemory mismatch (base=%p, state=%lx, prot=%lx)\n", mbi.BaseAddress, mbi.State, mbi.Protect);
        system("pause");
        return 14;
    }

    printf(">>> Query verified (base=%p, size=%llx, state=%lx, prot=%lx)\n", mbi.BaseAddress, (unsigned long long)mbi.RegionSize, mbi.State, mbi.Protect);

    if (!drv->FreeVirtualMemory(allocAddr, 0, MEM_RELEASE)) {
        printf(">>> FreeVirtualMemory failed!\n");
        system("pause");
        return 15;
    }

    printf(">>> Free verified\n");

    // Invalid-input cases: the driver must reject them and stay alive.
    // PID 4 (System) is refused.
    drv->AttachProcess(4);
    uint8_t tmp[16]{};
    if (drv->ReadProcessMemory((uint64_t)tmp, tmp, sizeof(tmp))) {
        printf(">>> ReadProcessMemory accepted PID 4!\n");
        system("pause");
        return 16;
    }

    drv->AttachProcess(pid);

    // A zero-size request is refused.
    if (drv->ReadProcessMemory((uint64_t)tmp, tmp, 0)) {
        printf(">>> ReadProcessMemory accepted size 0!\n");
        system("pause");
        return 17;
    }

    // A kernel address as the user buffer is refused.
    if (drv->ReadProcessMemory((uint64_t)tmp, (void*)0xFFFF800000000000ull, sizeof(tmp))) {
        printf(">>> ReadProcessMemory accepted a kernel buffer!\n");
        system("pause");
        return 18;
    }

    // An oversized request (over the 16 MB cap) is refused.
    if (drv->ReadProcessMemory((uint64_t)tmp, tmp, 0x2000000)) {
        printf(">>> ReadProcessMemory accepted an oversized request!\n");
        system("pause");
        return 19;
    }

    // An invalid protection mask is refused.
    uint64_t badAddr = (uint64_t)allocAddr, badSize = 0x1000, badOld = 0;
    if (drv->ProtectVirtualMemory(badAddr, badSize, 0xDEAD, badOld)) {
        printf(">>> ProtectVirtualMemory accepted a bogus protection!\n");
        system("pause");
        return 20;
    }

    // The driver still serves a valid request afterwards.
    allocAddr = 0;
    allocSize = 0x2000;
    if (!drv->AllocVirtualMemory(allocAddr, allocSize, PAGE_READWRITE, MEM_COMMIT | MEM_RESERVE)) {
        printf(">>> AllocVirtualMemory after invalid inputs failed!\n");
        system("pause");
        return 21;
    }

    if (!drv->FreeVirtualMemory(allocAddr, 0, MEM_RELEASE)) {
        printf(">>> FreeVirtualMemory after invalid inputs failed!\n");
        system("pause");
        return 22;
    }

    printf(">>> Invalid inputs rejected, driver still alive\n");

    system("pause");
    return 0;
}

DWORD GetProcessIdByName(const std::wstring& processName) {
    DWORD processId = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (!_wcsicmp(processName.c_str(), pe.szExeFile)) {
                processId = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }
    CloseHandle(hSnapshot);
    return processId;
}