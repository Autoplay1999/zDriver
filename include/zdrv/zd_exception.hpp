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

#define ZD_THROW(...) throw ::zd::error(::zd::format(__VA_ARGS__))
