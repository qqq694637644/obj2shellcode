#include "shellcode.h"

typedef int (WINAPI *fMessageBoxA)(
    _In_opt_ HWND hWnd,
    _In_opt_ LPCSTR lpText,
    _In_opt_ LPCSTR lpCaption,
    _In_ UINT uType);

SC_EXPORT_DATA(fMessageBoxA,myMessageboxa)

SC_EXPORT void ShellcodeFunctionCallExternExample(void) {

    //使用系统 API
    myMessageboxa(HWND(0), "Shellcode Function Call Extern Example", "Display from shellcode!", MB_OK | MB_TOPMOST);
    return;
}

SC_EXPORT void ShellcodeEntry(LPVOID lpParameter)
{
#ifndef _WIN64
    // 在函数内部首先调用 fix
    fix(lpParameter);
#endif

    // 然后调用真正的业务逻辑代码
    ShellcodeFunctionCallExternExample();
}