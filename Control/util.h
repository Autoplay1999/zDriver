#pragma once
#pragma auto_inline(off)

namespace util {
    static std::wstring DecodeString(std::string_view buffer) noexcept {
        std::wstring result;

        result.resize(buffer.size());

        for (size_t i = 0; i < buffer.size(); i++) {
            result[i] = static_cast<wchar_t>(static_cast<char>(256 - static_cast<int>(static_cast<wchar_t>(buffer[i]))));
        }

        return result;
    }

    static bool OpenURL(std::wstring_view url) noexcept {
        std::wstring wsOperation = DecodeString("\x91\x90\x9B\x92");
        HINSTANCE hInst = ::ShellExecuteW(NULL, L"open", url.data(), NULL, NULL, SW_SHOWNORMAL);
        return (uintptr_t)hInst > 32;
    }

    static bool HVCI_KMCI_ENABLED(bool& enabled) noexcept {
        enabled = false;

        SYSTEM_CODEINTEGRITY_INFORMATION ciPolicy;
        ULONG dummy = 0;

        ciPolicy.Length = sizeof(ciPolicy);
        ciPolicy.CodeIntegrityOptions = 0;
        if (!NT_SUCCESS(NtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            &ciPolicy,
            sizeof(ciPolicy),
            &dummy)))
            return false;

        enabled = (ciPolicy.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
        return true;
    }

    static time_t GetBootTime() noexcept {
        const ULONGLONG UNIX_EPOCH_BIAS_100NS = 116444736000000000ULL;

        ULONG returnLength;
        SYSTEM_TIMEOFDAY_INFORMATION timeOfDay{};

        if (!NT_SUCCESS(::ZwQuerySystemInformation(SystemTimeOfDayInformation, &timeOfDay, sizeof(timeOfDay), &returnLength)))
            return 0;

        return (timeOfDay.BootTime.QuadPart - UNIX_EPOCH_BIAS_100NS) / 10000000;
    }

    static bool GetTempDir(std::wstring& tempDir) noexcept {
        VMP_BEGIN_MUTATION("QtZ87vhoDajqfGsYP9rPlT5HPos7ur0ZPIzSSDVWZsn0y6Ujk28bNEFG7c3obkLi");

        NTSTATUS status;
        UNICODE_STRING variableName;
        UNICODE_STRING variableValue;
        SIZE_T bufferSize = 0x1000;

        tempDir.clear();

        std::wstring envTemp = DecodeString("\xAC\xBB\xB3\xB0");

        variableName.Buffer = envTemp.data();
        variableName.Length = (USHORT)(envTemp.size() * sizeof(wchar_t));
        variableName.MaximumLength = variableName.Length + sizeof(wchar_t);

        variableValue.Buffer = 0;

        if (!NT_SUCCESS(status = ::NtAllocateVirtualMemory(NtCurrentProcess(), (PVOID*)&variableValue.Buffer, 0, &bufferSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE))) {
            ZDRV_TRACE("NtAllocateVirtualMemory failed (%08X)", status);
            return false;
        }

        variableValue.Length = 0;
        variableValue.MaximumLength = (USHORT)bufferSize;

        if (!NT_SUCCESS(status = ::RtlQueryEnvironmentVariable_U((PUNICODE_STRING)::GetEnvironmentStringsW(), &variableName, &variableValue))) {
            if (!NT_SUCCESS(status = ::NtFreeVirtualMemory(NtCurrentProcess(), (PVOID*)&variableValue.Buffer, &bufferSize, MEM_RELEASE))) {
                ZDRV_TRACE("NtFreeVirtualMemory failed (%08X)", status);
            }
            ZDRV_TRACE("RtlQueryEnvironmentVariable_U failed (%08X)", status);
            return false;
        }

        tempDir = variableValue.Buffer;

        if (!NT_SUCCESS(status = ::NtFreeVirtualMemory(NtCurrentProcess(), (PVOID*)&variableValue.Buffer, &bufferSize, MEM_RELEASE))) {
            ZDRV_TRACE("NtFreeVirtualMemory failed (%08X)", status);
            return false;
        }

        VMP_END();
        return true;
    }

    static bool DoesFileExist(std::wstring_view wsFilePath, FILE_NETWORK_OPEN_INFORMATION* pFileInfo = nullptr) noexcept {
        assert(!wsFilePath.empty());
        VMP_BEGIN_MUTATION("cDvVLho4lISdPiMZ6N9YjDMsDGnhjGXCEgGzg6FBBllDHRmERnkcQJEK0l4N5rAQ");

        NTSTATUS status;
        OBJECT_ATTRIBUTES objAttributes;
        UNICODE_STRING usFileName;
        FILE_NETWORK_OPEN_INFORMATION fileInfo;

        if (!NT_SUCCESS(status = ::RtlDosPathNameToNtPathName_U_WithStatus(wsFilePath.data(), &usFileName, NULL, NULL))) {
            ZDRV_TRACE("RtlDosPathNameToNtPathName_U_WithStatus failed (%08X)", status);
            return false;
        }

        InitializeObjectAttributes(&objAttributes, &usFileName, OBJ_CASE_INSENSITIVE, NULL, NULL);

        if (!NT_SUCCESS(status = ::NtQueryFullAttributesFile(&objAttributes, &fileInfo))) {
            ::RtlFreeUnicodeString(&usFileName);

            if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
                ZDRV_TRACE("NtQueryFullAttributesFile failed (%08X)", status);
            }

            return false;
        }

        if (pFileInfo)
            *pFileInfo = fileInfo;

        ::RtlFreeUnicodeString(&usFileName);
        VMP_END();
        return true;
    }

    static bool OpenFile(HANDLE& hFile, std::wstring_view wsFilePath, bool createIfNotExist) noexcept {
        assert(!wsFilePath.empty());
        VMP_BEGIN_MUTATION("k9HSeq2RQ0fzP9R7uiWRvYKSms4JZfhIp39ZL4itzAExzBF5S7YMTXCjzOonDfHs");
        NTSTATUS status;
        OBJECT_ATTRIBUTES objAttr;
        UNICODE_STRING usFileName;
        IO_STATUS_BLOCK ioStatusBlock;
        ULONG createDisposition;

        if (!NT_SUCCESS(status = ::RtlDosPathNameToNtPathName_U_WithStatus(wsFilePath.data(), &usFileName, NULL, NULL))) {
            ZDRV_TRACE("RtlDosPathNameToNtPathName_U_WithStatus failed (%08X)", status);
            return false;
        }

        InitializeObjectAttributes(&objAttr, &usFileName, OBJ_CASE_INSENSITIVE, NULL, NULL);

        createDisposition = createIfNotExist ? FILE_OPEN_IF : FILE_OPEN;

        hFile = INVALID_HANDLE_VALUE;

        if (!NT_SUCCESS(status = ::NtCreateFile(
            &hFile,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            &objAttr,
            &ioStatusBlock,
            NULL,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            createDisposition,
            FILE_SYNCHRONOUS_IO_NONALERT,
            NULL,
            0
        ))) {
            ::RtlFreeUnicodeString(&usFileName);
            ZDRV_TRACE("NtCreateFile failed (%08X)", status);
            return false;
        }

        ::RtlFreeUnicodeString(&usFileName);
        VMP_END();
        return NT_SUCCESS(status);
    }

    static bool ReadFileToBuffer(std::wstring_view wsFilePath, std::string& buffer) noexcept {
        assert(!wsFilePath.empty());
        VMP_BEGIN_MUTATION("xlsodsu3ttIykaWiXDjO58GK1SxxKB0EfFja0WvcKCmBOu7jPWp70F1CGvw7sx5p");

        NTSTATUS status;
        HANDLE hFile;
        IO_STATUS_BLOCK ioStatusBlock;
        FILE_NETWORK_OPEN_INFORMATION fileInfo;

        if (!DoesFileExist(wsFilePath, &fileInfo))
            return false;

        if (!OpenFile(hFile, wsFilePath, false))
            return false;

        buffer.resize(fileInfo.EndOfFile.QuadPart);

        if (!NT_SUCCESS(status = ::NtReadFile(hFile, NULL, NULL, NULL, &ioStatusBlock, buffer.data(), (ULONG)fileInfo.EndOfFile.QuadPart, NULL, NULL))) {
            ::NtClose(hFile);
            ZDRV_TRACE("NtReadFile failed (%08X)", status);
            return false;
        }

        ::NtClose(hFile);
        VMP_END();
        return true;
    }

    static bool WriteFileFromBuffer(std::wstring_view wsFilePath, const std::string& buffer) noexcept {
        assert(!wsFilePath.empty());
        VMP_BEGIN_MUTATION("8GqhqyRgDBGyiJY5C0PxLXyshOZiSbTfq8foxfLbbxdtFdvziWU4C6Byd0S441lp");

        NTSTATUS status;
        HANDLE hFile;
        IO_STATUS_BLOCK ioStatusBlock;

        if (!OpenFile(hFile, wsFilePath, true))
            return false;

        ULONG bytesToWrite = static_cast<ULONG>(buffer.size());
        if (!NT_SUCCESS(status = ::NtWriteFile(
            hFile,
            NULL,
            NULL,
            NULL,
            &ioStatusBlock,
            (PVOID)buffer.data(),
            bytesToWrite,
            NULL,
            NULL
        ))) {
            ::NtClose(hFile);
            ZDRV_TRACE("NtWriteFile failed (%08X)", status);
            return false;
        }

        ::NtClose(hFile);
        VMP_END();
        return true;
    }
}