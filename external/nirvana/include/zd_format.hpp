#pragma once
#include <format>
#include <string>
#include <string_view>

namespace zd {

template <class... Args>
[[nodiscard]] std::string format(std::string_view fmt, Args&&... args) {
    return std::vformat(fmt, std::make_format_args(args...));
}

template <class... Args>
[[nodiscard]] std::wstring format(std::wstring_view fmt, Args&&... args) {
    return std::vformat(fmt, std::make_wformat_args(args...));
}

} // namespace zd
