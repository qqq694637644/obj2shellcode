#include "shellcode.h"
#include "xorstr.hpp"
//#include "cloakwork.h"
//typedef int (WINAPI **fMessageBoxA)(
//     HWND hWnd,
//     LPCWSTR lpText,
//     LPCWSTR lpCaption,
//     UINT uType);
typedef int (WINAPI* fMessageBoxA)(
    HWND hWnd,
    LPCSTR lpText,
    LPCSTR lpCaption,
    UINT uType);
SC_EXPORT_DATA(fMessageBoxA, myMessageboxa)


struct TestStruct {
	uint32_t member_a; // 偏移 +0
	uint32_t member_b; // 偏移 +4
	uint64_t member_c; // 偏移 +8 (x64下) 或 +8 (x86下)
	uint32_t member_d; // 偏移 +16 (x64下) 或 +12 (x86下)
};

TestStruct g_inst;

SC_EXPORT void ShellcodeFunctionCallExternExample(void) {

	g_inst.member_a = 0xAAAAAAAA;
	g_inst.member_b = 0xBBBBBBBB;
	g_inst.member_c = 0xCCCCCCCCDDDDDDDD;
	g_inst.member_d = 0xEEEEEEEE;
 //   auto ptr = &inst;
	//ptr->a = 1;
	//ptr->b = 2;
	//ptr->c = 3;
	//ptr->d = 4;
    //CW_STR("Hello World");
    //int key = CW_INT(0xDEADBEEF);
    //使用系统 API
    LI_FN(MessageBoxA)(HWND(0), "Shellcode Function Call Extern Example", "Display from shellcode!", MB_OK | MB_TOPMOST);
}