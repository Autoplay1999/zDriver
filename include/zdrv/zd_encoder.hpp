#pragma once
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <zlib.h>

#include "zd_aes.hpp"
#include "zd_exception.hpp"

namespace zd {

// Compress (zlib, best) -> AES-256-CBC -> prepend 4-byte signature.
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
    static constexpr size_t chunk_size = 64 * 1024;

    static buffer compress(bytes input) {
        z_stream stream{};
        if (::deflateInit(&stream, Z_BEST_COMPRESSION) != Z_OK)
            ZD_THROW("encoder: deflateInit failed");

        stream.avail_in = static_cast<uInt>(input.size());
        stream.next_in = const_cast<Bytef*>(input.data());

        buffer output;
        uint8_t chunk[chunk_size];
        int ret;
        do {
            stream.avail_out = sizeof(chunk);
            stream.next_out = chunk;
            ret = ::deflate(&stream, Z_FINISH);
            if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
                ::deflateEnd(&stream);
                ZD_THROW("encoder: deflate failed ({})", ret);
            }
            output.append(reinterpret_cast<char*>(chunk), sizeof(chunk) - stream.avail_out);
        } while (ret != Z_STREAM_END);

        ::deflateEnd(&stream);
        return output;
    }

    static buffer decompress(bytes input) {
        z_stream stream{};
        if (::inflateInit(&stream) != Z_OK)
            ZD_THROW("encoder: inflateInit failed");

        stream.avail_in = static_cast<uInt>(input.size());
        stream.next_in = const_cast<Bytef*>(input.data());

        buffer output;
        uint8_t chunk[chunk_size];
        int ret;
        do {
            stream.avail_out = sizeof(chunk);
            stream.next_out = chunk;
            ret = ::inflate(&stream, Z_NO_FLUSH);
            if (ret != Z_OK && ret != Z_STREAM_END) {
                ::inflateEnd(&stream);
                ZD_THROW("encoder: inflate failed ({})", ret);
            }
            output.append(reinterpret_cast<char*>(chunk), sizeof(chunk) - stream.avail_out);
        } while (ret != Z_STREAM_END);

        ::inflateEnd(&stream);
        return output;
    }
};

} // namespace zd
