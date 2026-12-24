#pragma once
#pragma comment(lib, "bcrypt.lib")

#include <windows.h>
#include <bcrypt.h>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "zd_exception.hpp"

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace zd {

namespace detail {

struct algorithm_handle {
    BCRYPT_ALG_HANDLE h{};
    algorithm_handle() = default;
    algorithm_handle(const algorithm_handle&) = delete;
    algorithm_handle& operator=(const algorithm_handle&) = delete;
    ~algorithm_handle() {
        if (h)
            ::BCryptCloseAlgorithmProvider(h, 0);
    }
};

struct symmetric_key {
    BCRYPT_KEY_HANDLE h{};
    symmetric_key() = default;
    symmetric_key(const symmetric_key&) = delete;
    symmetric_key& operator=(const symmetric_key&) = delete;
    ~symmetric_key() {
        if (h)
            ::BCryptDestroyKey(h);
    }
};

inline void check(NTSTATUS status, const char* step) {
    if (!NT_SUCCESS(status))
        ZD_THROW("{} failed (0x{:08X})", step, static_cast<unsigned>(status));
}

} // namespace detail

// AES-256-CBC with PKCS#7 padding.
class aes256 {
  public:
    explicit aes256(std::string_view key) {
        if (key.size() != 32)
            ZD_THROW("aes256: key must be 32 bytes, got {}", key.size());

        detail::check(::BCryptOpenAlgorithmProvider(&m_alg.h, BCRYPT_AES_ALGORITHM, nullptr, 0), "BCryptOpenAlgorithmProvider");
        detail::check(::BCryptSetProperty(m_alg.h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0), "BCryptSetProperty(CBC)");

        DWORD cb = 0;
        detail::check(::BCryptGetProperty(m_alg.h, BCRYPT_BLOCK_LENGTH, (PUCHAR)&m_blockLength, sizeof(m_blockLength), &cb, 0), "BCryptGetProperty(BLOCK_LENGTH)");
        detail::check(::BCryptGenerateSymmetricKey(m_alg.h, &m_key.h, nullptr, 0, (PUCHAR)key.data(), static_cast<ULONG>(key.size()), 0), "BCryptGenerateSymmetricKey");
    }

    std::string encrypt(std::span<const uint8_t> data) {
        if (data.empty())
            ZD_THROW("aes256::encrypt: empty input");

        // ponytail: zero IV keeps compatibility with already-packed resources.
        // Switch to a random IV (stored before the ciphertext) when repacking.
        std::vector<uint8_t> iv(m_blockLength, 0);

        ULONG outSize = 0;
        detail::check(::BCryptEncrypt(m_key.h, (PUCHAR)data.data(), static_cast<ULONG>(data.size()), nullptr,
                                      iv.data(), m_blockLength, nullptr, 0, &outSize, BCRYPT_BLOCK_PADDING),
                      "BCryptEncrypt(size)");

        std::string out(outSize, '\0');
        detail::check(::BCryptEncrypt(m_key.h, (PUCHAR)data.data(), static_cast<ULONG>(data.size()), nullptr,
                                      iv.data(), m_blockLength, (PUCHAR)out.data(), outSize, &outSize, BCRYPT_BLOCK_PADDING),
                      "BCryptEncrypt");
        out.resize(outSize);
        return out;
    }

    std::string decrypt(std::span<const uint8_t> data) {
        if (data.empty() || data.size() % m_blockLength != 0)
            ZD_THROW("aes256::decrypt: input must be a non-empty multiple of {}", m_blockLength);

        std::vector<uint8_t> iv(m_blockLength, 0);

        ULONG outSize = 0;
        detail::check(::BCryptDecrypt(m_key.h, (PUCHAR)data.data(), static_cast<ULONG>(data.size()), nullptr,
                                      iv.data(), m_blockLength, nullptr, 0, &outSize, BCRYPT_BLOCK_PADDING),
                      "BCryptDecrypt(size)");

        std::string out(outSize, '\0');
        detail::check(::BCryptDecrypt(m_key.h, (PUCHAR)data.data(), static_cast<ULONG>(data.size()), nullptr,
                                      iv.data(), m_blockLength, (PUCHAR)out.data(), outSize, &outSize, BCRYPT_BLOCK_PADDING),
                      "BCryptDecrypt");
        out.resize(outSize);
        return out;
    }

  private:
    detail::algorithm_handle m_alg;
    detail::symmetric_key m_key;
    ULONG m_blockLength{};
};

inline std::string aes_encrypt(std::span<const uint8_t> data, std::string_view key) {
    return aes256(key).encrypt(data);
}

inline std::string aes_decrypt(std::span<const uint8_t> data, std::string_view key) {
    return aes256(key).decrypt(data);
}

} // namespace zd
