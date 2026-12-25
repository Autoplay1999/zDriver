#include <windows.h>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include <hamakaze.h>

static void __cdecl LogCallback(KDU_LOG_LEVEL level, const char* message) {
    printf("[KDU:%d] %s\n", static_cast<int>(level), message ? message : "");
    fflush(stdout);
}

static bool ReadFileAll(const char* path, std::vector<unsigned char>& out) {
    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) {
        return false;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return false;
    }
    long size = ftell(f);
    if (size <= 0) {
        fclose(f);
        return false;
    }
    rewind(f);
    out.resize(static_cast<size_t>(size));
    size_t got = fread(out.data(), 1, out.size(), f);
    fclose(f);
    return got == out.size();
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: KduSweep.exe <providerId> [--map <driver.sys> [shellVersion]]\n");
        return 2;
    }

    const char* arg = argv[1];
    if (arg[0] == '\0' || !std::isdigit(static_cast<unsigned char>(arg[0]))) {
        fprintf(stderr, "Invalid providerId: %s\n", arg);
        return 2;
    }

    errno = 0;
    char* end = nullptr;
    unsigned long providerId = std::strtoul(arg, &end, 10);
    if (errno == ERANGE || !end || end == arg || *end != '\0' ||
        providerId > static_cast<unsigned long>((std::numeric_limits<ULONG>::max)())) {
        fprintf(stderr, "Invalid providerId: %s\n", arg);
        return 2;
    }

    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    KDUSetLogCallback(LogCallback);

    if (argc >= 4 && std::strcmp(argv[2], "--map") == 0) {
        ULONG shellVer = 1;
        if (argc >= 5) {
            const char* sarg = argv[4];
            if (sarg[0] == '\0' || !std::isdigit(static_cast<unsigned char>(sarg[0]))) {
                fprintf(stderr, "Invalid shellVersion: %s\n", sarg);
                return 2;
            }
            errno = 0;
            char* send = nullptr;
            unsigned long sv = std::strtoul(sarg, &send, 10);
            if (errno == ERANGE || !send || send == sarg || *send != '\0' ||
                sv > static_cast<unsigned long>((std::numeric_limits<ULONG>::max)())) {
                fprintf(stderr, "Invalid shellVersion: %s\n", sarg);
                return 2;
            }
            shellVer = static_cast<ULONG>(sv);
        }

        std::vector<unsigned char> drvBuf;
        if (!ReadFileAll(argv[3], drvBuf)) {
            fprintf(stderr, "[SWEEP] Failed to read driver file: %s\n", argv[3]);
            return 2;
        }

        printf("[SWEEP] Mapping %s (%zu bytes) with provider %lu (shell=%lu)\n",
               argv[3], drvBuf.size(), providerId, static_cast<unsigned long>(shellVer));
        BOOL ok = KDUMapDriverFromMemory(
            static_cast<ULONG>(providerId),
            shellVer,
            drvBuf.data(),
            drvBuf.size(),
            nullptr,
            nullptr);
        printf("[SWEEP] Provider %lu result=%s\n", providerId, ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }

    printf("[SWEEP] Testing provider %lu against PID %lu\n", providerId, GetCurrentProcessId());
    BOOL ok = KDUDisableProcessProtection(static_cast<ULONG>(providerId), GetCurrentProcessId());
    printf("[SWEEP] Provider %lu result=%s\n", providerId, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
