#pragma once
#include <stdexcept>
#include <string>

#include "zd_format.hpp"

namespace zd {

class error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

} // namespace zd

#define ZD_THROW(msg, ...) throw ::zd::error(::zd::format(msg __VA_OPT__(, ) __VA_ARGS__))
