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

#include <zd_format.hpp>
#include <VMProtectSDK.h>
#include <xorstr.hpp>
#pragma push_macro("Add2Ptr")
#undef Add2Ptr
// Syscall.h is C: MSVC C++ rejects its PVOID -> PULONG assignment.
#define Add2Ptr(P, I) ((PULONG)((PUCHAR)(P) + (I)))
#include <Syscall.h>
#pragma pop_macro("Add2Ptr")
#include <zd_encoder.hpp>

#if defined(_ZDRV_VERBOSE) || defined(_DEBUG)
#   define ZDRV_TRACE(fmt, ...) printf("[ZDriver.Client] " fmt "\n",__VA_ARGS__)
#   define ZDRV_TRACE_FUNC_ENTER(funcName) printf_s("[ZDriver.Client] Entering [%s]\n", funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName) printf_s("[ZDriver.Client] Leaving [%s]\n", funcName)
#else
#   define ZDRV_TRACE(fmt, ...)
#   define ZDRV_TRACE_FUNC_ENTER(funcName)
#   define ZDRV_TRACE_FUNC_LEAVE(funcName)
#endif