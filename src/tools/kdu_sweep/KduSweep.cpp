#include <windows.h>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <hamakaze.h>

static void __cdecl LogCallback(KDU_LOG_LEVEL level, const char* message) {
    printf("[KDU:%d] %s\n", static_cast<int>(level), message ? message : "");
    fflush(stdout);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: KduSweep.exe <providerId>\n");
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

    printf("[SWEEP] Testing provider %lu against PID %lu\n", providerId, GetCurrentProcessId());
    BOOL ok = KDUDisableProcessProtection(static_cast<ULONG>(providerId), GetCurrentProcessId());
    printf("[SWEEP] Provider %lu result=%s\n", providerId, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
