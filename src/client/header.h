#pragma once

#define WIN32_LEAN_AND_MEAN // Exclude rarely-used stuff from Windows headers

#include <KNSoft/NDK/NDK.h>

#include <shellapi.h>

#include <cstdint>
#include <cassert>
#include <memory>
#include <string>
#include <filesystem>

#include <zdrv/zd_format.hpp>
#include <VMProtectSDK.h>
#define JM_XORSTR_DISABLE_AVX_INTRINSICS
#include <xorstr.hpp>
#ifndef XS
#define _XSW(x) (PCWCH) XS(L##x)
#define _XS8(x) (PCCH) XS(u8##x)
#define XS(x) xorstr_(x)
#define XSA(x) (PCCH) XS(x)
#define XSW(x) _XSW(x)
#define XS8(x) _XS8(x)
#endif
#pragma push_macro("Add2Ptr")
#undef Add2Ptr
// Syscall.h is C: MSVC C++ rejects its PVOID -> PULONG assignment.
#define Add2Ptr(P, I) ((PULONG)((PUCHAR)(P) + (I)))
#include <Syscall.h>
#pragma pop_macro("Add2Ptr")
#include <zdrv/zd_encoder.hpp>

#if defined(_ZDRV_VERBOSE) || defined(_DEBUG)
#define ZDRV_TRACE(fmt, ...) printf("[ZDriver.Client] " fmt "\n", __VA_ARGS__)
#define ZDRV_TRACE_FUNC_ENTER(funcName) printf_s("[ZDriver.Client] Entering [%s]\n", funcName)
#define ZDRV_TRACE_FUNC_LEAVE(funcName) printf_s("[ZDriver.Client] Leaving [%s]\n", funcName)
#else
#define ZDRV_TRACE(fmt, ...)
#define ZDRV_TRACE_FUNC_ENTER(funcName)
#define ZDRV_TRACE_FUNC_LEAVE(funcName)
#endif