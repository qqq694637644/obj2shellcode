#include "shellcode.h"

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
SC_EXPORT void ShellcodeFunctionCallExternExample(void) {

    //使用系统 API
    myMessageboxa(HWND(0), "Shellcode Function Call Extern Example", "Display from shellcode!", MB_OK | MB_TOPMOST);
}