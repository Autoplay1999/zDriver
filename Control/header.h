#pragma once

#define WIN32_LEAN_AND_MEAN             // Exclude rarely-used stuff from Windows headers

#include <phnt/phnt_windows.h>
#include <phnt/phnt.h>

#include <shellapi.h>

#include <cstdint>
#include <cassert>
#include <memory>
#include <vector>
#include <string>
#include <array>
#include <filesystem>
#include <format>

#include <misc/stl_format.h>
#include <vmp/VMProtectSDK.h>
#include <xorstr/xorstr.hpp>

#if defined(_ZDRV_VERBOSE) || defined(_DEBUG)
#   define ZDRV_TRACE(fmt, ...) printf("[ZDriver.Client] " fmt "\n",__VA_ARGS__)
#   define ZDRV_TRACE_FUNC_ENTER(funcName) printf_s("[ZDriver.Client] Entering [%s]\n", funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName) printf_s("[ZDriver.Client] Leaving [%s]\n", funcName)
#else
#   define ZDRV_TRACE(fmt, ...)
#   define ZDRV_TRACE_FUNC_ENTER(funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName)
#endif