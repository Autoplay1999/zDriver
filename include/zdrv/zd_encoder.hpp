#pragma once
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "zd_aes.hpp"
#include "zd_exception.hpp"

#ifndef COMPRESSION_FORMAT_XPRESS_HUFF
#define COMPRESSION_FORMAT_XPRESS_HUFF (0x0004)
#endif
#ifndef COMPRESSION_ENGINE_MAXIMUM
#define COMPRESSION_ENGINE_MAXIMUM (0x0100)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif

namespace zd {

// Compress (ntdll XPRESS_HUFF, with raw fallback) -> AES-256-CBC -> prepend 4-byte signature.
class encoder {
  public:
    using buffer = std::string;
    using bytes = std::span<const uint8_t>;

    static std::shared_ptr<buffer> encode(std::string_view data, std::string_view key, std::string_view sig) {
        if (sig.size() != signature_size)
            ZD_THROW("encoder: signature must be {} bytes, got {}", signature_size, sig.size());

        auto compressed = compress({reinterpret_cast<const uint8_t*>(data.data()), data.size()});
        auto encrypted = aes_encrypt({reinterpret_cast<const uint8_t*>(compressed.data()), compressed.size()}, key);

        auto result = std::make_shared<buffer>(sig);
        result->append(encrypted);
        return result;
    }

    static std::shared_ptr<buffer> decode(std::string_view data, std::string_view key, std::string_view sig) {
        if (sig.size() != signature_size)
            ZD_THROW("encoder: signature must be {} bytes, got {}", signature_size, sig.size());
        if (data.size() <= signature_size || std::memcmp(data.data(), sig.data(), signature_size) != 0)
            ZD_THROW("encoder: invalid signature");

        data.remove_prefix(signature_size);
        auto decrypted = aes_decrypt({reinterpret_cast<const uint8_t*>(data.data()), data.size()}, key);
        return std::make_shared<buffer>(decompress({reinterpret_cast<const uint8_t*>(decrypted.data()), decrypted.size()}));
    }

  private:
    static constexpr size_t signature_size = 4;
    static constexpr size_t header_size = sizeof(uint32_t) + sizeof(uint8_t);
    static constexpr uint32_t max_uncompressed_size = 64u * 1024u * 1024u;
    static constexpr uint8_t mode_raw = 0;
    static constexpr uint8_t mode_xpress_huff = 1;

    using pfn_rtl_get_ws_size = NTSTATUS(NTAPI*)(USHORT, PULONG, PULONG);
    using pfn_rtl_compress = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
    using pfn_rtl_decompress_ex = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);

    struct ntdll_compression {
        pfn_rtl_get_ws_size get_workspace_size{};
        pfn_rtl_compress compress_buffer{};
        pfn_rtl_decompress_ex decompress_buffer_ex{};

        static const ntdll_compression& instance() {
            static const ntdll_compression api = [] {
                ntdll_compression c{};
                HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
                if (ntdll) {
                    c.get_workspace_size = reinterpret_cast<pfn_rtl_get_ws_size>(::GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"));
                    c.compress_buffer = reinterpret_cast<pfn_rtl_compress>(::GetProcAddress(ntdll, "RtlCompressBuffer"));
                    c.decompress_buffer_ex = reinterpret_cast<pfn_rtl_decompress_ex>(::GetProcAddress(ntdll, "RtlDecompressBufferEx"));
                }
                return c;
            }();
            if (!api.get_workspace_size || !api.compress_buffer || !api.decompress_buffer_ex)
                ZD_THROW("encoder: ntdll compression APIs unavailable");
            return api;
        }
    };

    static buffer pack_header(uint32_t original_size, uint8_t mode, size_t payload_reserve) {
        buffer out;
        out.reserve(header_size + payload_reserve);
        out.append(reinterpret_cast<const char*>(&original_size), sizeof(original_size));
        out.push_back(static_cast<char>(mode));
        return out;
    }

    static buffer compress(bytes input) {
        if (input.size() > max_uncompressed_size)
            ZD_THROW("encoder: input exceeds max size ({})", input.size());

        const auto original_size = static_cast<uint32_t>(input.size());
        if (original_size == 0)
            return pack_header(0, mode_raw, 0);

        const auto& api = ntdll_compression::instance();
        constexpr USHORT format_and_engine = COMPRESSION_FORMAT_XPRESS_HUFF | COMPRESSION_ENGINE_MAXIMUM;

        ULONG compress_ws_size = 0;
        ULONG fragment_ws_size = 0;
        NTSTATUS status = api.get_workspace_size(format_and_engine, &compress_ws_size, &fragment_ws_size);
        if (!NT_SUCCESS(status))
            ZD_THROW("encoder: RtlGetCompressionWorkSpaceSize failed (0x{:08X})", static_cast<uint32_t>(status));

        std::vector<uint8_t> workspace(compress_ws_size);
        std::vector<uint8_t> compressed(original_size);
        ULONG final_size = 0;

        status = api.compress_buffer(
            format_and_engine,
            const_cast<PUCHAR>(input.data()),
            original_size,
            compressed.data(),
            original_size,
            4096,
            &final_size,
            workspace.data());

        if (NT_SUCCESS(status) && final_size > 0 && final_size < original_size) {
            buffer out = pack_header(original_size, mode_xpress_huff, final_size);
            out.append(reinterpret_cast<const char*>(compressed.data()), final_size);
            return out;
        }

        if (!NT_SUCCESS(status) && status != STATUS_BUFFER_TOO_SMALL)
            ZD_THROW("encoder: RtlCompressBuffer failed (0x{:08X})", static_cast<uint32_t>(status));

        // Incompressible or did not shrink: store raw bytes.
        buffer out = pack_header(original_size, mode_raw, original_size);
        out.append(reinterpret_cast<const char*>(input.data()), original_size);
        return out;
    }

    static buffer decompress(bytes input) {
        if (input.size() < header_size)
            ZD_THROW("encoder: truncated payload header");

        uint32_t original_size = 0;
        std::memcpy(&original_size, input.data(), sizeof(original_size));
        const uint8_t mode = input[sizeof(original_size)];
        const bytes payload = input.subspan(header_size);

        if (original_size > max_uncompressed_size)
            ZD_THROW("encoder: uncompressed size exceeds limit ({})", original_size);

        if (mode == mode_raw) {
            if (payload.size() != original_size)
                ZD_THROW("encoder: raw payload size mismatch");
            return buffer(reinterpret_cast<const char*>(payload.data()), payload.size());
        }

        if (mode != mode_xpress_huff || original_size == 0 || payload.empty())
            ZD_THROW("encoder: invalid compressed payload");

        const auto& api = ntdll_compression::instance();
        ULONG compress_ws_size = 0;
        ULONG fragment_ws_size = 0;
        NTSTATUS status = api.get_workspace_size(COMPRESSION_FORMAT_XPRESS_HUFF, &compress_ws_size, &fragment_ws_size);
        if (!NT_SUCCESS(status))
            ZD_THROW("encoder: RtlGetCompressionWorkSpaceSize failed (0x{:08X})", static_cast<uint32_t>(status));

        std::vector<uint8_t> workspace(fragment_ws_size);
        buffer out(original_size, '\0');
        ULONG final_size = 0;

        status = api.decompress_buffer_ex(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            reinterpret_cast<PUCHAR>(out.data()),
            original_size,
            const_cast<PUCHAR>(payload.data()),
            static_cast<ULONG>(payload.size()),
            &final_size,
            workspace.data());

        if (!NT_SUCCESS(status) || final_size != original_size)
            ZD_THROW("encoder: RtlDecompressBufferEx failed (0x{:08X})", static_cast<uint32_t>(status));

        return out;
    }
};

} // namespace zd
