#include <cstdio>
#include <string>
#include <string_view>

#include <zdrv/zd_encoder.hpp>
#include <zdrv/zd_format.hpp>

static int g_failures = 0;

// No assert: Release builds define NDEBUG.
#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                               \
        }                                                               \
    } while (0)

int main() {
    // format
    CHECK(zd::format("{} + {} = {}", 1, 2, 3) == "1 + 2 = 3");
    CHECK(zd::format(L"{:X}", 0xbeef) == L"BEEF");

    std::string_view key = "0123456789abcdef0123456789abcdef"; // 32 bytes
    std::string_view sig = "ZDRV";

    // encoder round-trip
    std::string payload = "the quick brown fox jumps over the lazy dog";
    auto packed = zd::encoder::encode(payload, key, sig);
    CHECK(packed->size() > sig.size());
    CHECK(packed->compare(0, sig.size(), sig) == 0);
    CHECK(*zd::encoder::decode(*packed, key, sig) == payload);

    // empty payload
    auto packedEmpty = zd::encoder::encode("", key, sig);
    CHECK(*zd::encoder::decode(*packedEmpty, key, sig) == "");

    // compressible data actually shrinks
    std::string big(10 * 1024, 'A');
    auto packedBig = zd::encoder::encode(big, key, sig);
    CHECK(packedBig->size() < big.size());
    CHECK(*zd::encoder::decode(*packedBig, key, sig) == big);

    // wrong signature is rejected
    bool threw = false;
    try {
        (void)zd::encoder::decode(*packed, key, "NOPE");
    } catch (const zd::error&) {
        threw = true;
    }
    CHECK(threw);

    // truncated ciphertext is rejected (length is not a block multiple)
    threw = false;
    try {
        (void)zd::encoder::decode(packed->substr(0, packed->size() - 1), key, sig);
    } catch (const zd::error&) {
        threw = true;
    }
    CHECK(threw);

    if (g_failures) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("all checks passed\n");
    return 0;
}
