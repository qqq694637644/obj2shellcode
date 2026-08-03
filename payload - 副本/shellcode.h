#pragma once
#include "lazy_importer.hpp"
#ifndef _M_IX86
#include "xorstr.hpp"
#else
#define xorstr_(str) (str)
#endif //

#include <Windows.h>
#include <cstdio>
#define SC_EXPORT extern "C" _declspec(dllexport)
#define SC_EXPORT_DATA(type, data)                                                                                     \
    extern "C" _declspec(dllexport) type data;                                                                         \
    type                                 data;


#define SC_EXPORT_DATAV2(variable_declaration) \
    extern "C" __declspec(dllexport) variable_declaration; \
    variable_declaration;

template <typename T, size_t N>
constexpr size_t ArrNum(T (&A)[N]) {
    return N;
}

template <typename... Args>
void __DbgPrint(const char *format, Args... args) {
    CHAR buf[512];
    LI_FN(memset)(buf, 0, sizeof(buf));
    LI_FN(sprintf)(buf, format, args...);
    LI_FN(OutputDebugStringA)(buf);
}
template <typename... Args>
void __WDbgPrint(const wchar_t* format, Args... args) {
	WCHAR buf[512];
	// memset 按字节清零，对宽字符数组依然有效
	LI_FN(memset)(buf, 0, sizeof(buf));

	LI_FN(wsprintfW)(buf, format, args...);

	LI_FN(OutputDebugStringW)(buf);
}
template <typename... Args>
void __Msg(const char* format, Args... args) {
	CHAR buf[512];
	LI_FN(memset)(buf, 0, sizeof(buf));
	LI_FN(sprintf)(buf, format, args...);
	LI_FN(MessageBoxA)(HWND(0),buf, LPCSTR(0), UINT(0));
}
//template <typename... Args>
//void __WMsg(const wchar_t* format, Args... args) {
//	wchar_t buf[512];
//	LI_FN(memset)(buf, 0, sizeof(buf));
//	LI_FN(wsprintf)
//		(buf, format, args...);
//	LI_FN(MessageBoxW)(HWND(0), buf, LPWSTR(0), UINT(0));
//}
//#define myDEBUG
#ifdef myDEBUG
#define DbgPrint(format, ...) __DbgPrint("[ payload ]" format "\t --line: %05d \n", __VA_ARGS__, __LINE__)
#define MsgPrint(format, ...) __Msg("[ payload ]" format "\t --line: %05d \n", __VA_ARGS__, __LINE__)
#define WDbgPrint(format, ...) __WDbgPrint(L"[ payload ]" format L"\t --line: %05d \n", __VA_ARGS__, __LINE__)
//#define WMsgPrint(format, ...) __WMsg(L"[ payload ]" format L"\t --line: %05d \n", __VA_ARGS__, __LINE__)
#else
	// 在非调试模式下，定义为空操作 ((void)0)
	// 这样既满足了编译器的语法要求，又不会生成任何汇编代码，
	// 且预处理器/编译器会丢弃参数中的字符串，减小 Shellcode 体积。
#define DbgPrint(format, ...) ((void)0)
#define MsgPrint(format, ...) ((void)0)
#define WDbgPrint(format, ...) ((void)0)
//#define WMsgPrint(format, ...) ((void)0)
#endif // _DEBUG

