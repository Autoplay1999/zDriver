#pragma once

#define WIN32_LEAN_AND_MEAN             // Exclude rarely-used stuff from Windows headers

//#include <phnt_windows.h>
//#include <phnt.h>

#include <KNSoft/NDK/NDK.h>

#include <shellapi.h>

#include <cstdint>
#include <cassert>
#include <memory>
#include <vector>
#include <string>
#include <array>
#include <filesystem>
#include <format>

#include <std_format_ext.h>
#include <VMProtectSDK.h>
#include <xorstr.hpp>
#include <KNSoft/Syscall/Syscall.h>
#include <data_encoder.h>

#if defined(_ZDRV_VERBOSE) || defined(_DEBUG)
#   define ZDRV_TRACE(fmt, ...) printf("[ZDriver.Client] " fmt "\n",__VA_ARGS__)
#   define ZDRV_TRACE_FUNC_ENTER(funcName) printf_s("[ZDriver.Client] Entering [%s]\n", funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName) printf_s("[ZDriver.Client] Leaving [%s]\n", funcName)
#else
#   define ZDRV_TRACE(fmt, ...)
#   define ZDRV_TRACE_FUNC_ENTER(funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName)
#endif