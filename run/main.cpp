#ifdef _WIN64
#ifdef _DEBUG
#include "payload.hpp"
#else
#include "payload.hpp"
#endif
#else
#ifdef _DEBUG
#include "payload.hpp"
#else
#include "payload.hpp"
#endif
#endif // _WIN64

#include <stdio.h>
#include <Windows.h>

int APIENTRY WinMain(
	_In_ HINSTANCE hInstance,
	_In_opt_ HINSTANCE hPrevInstance,
	_In_ LPSTR    lpCmdLine,
	_In_ int      nCmdShow
){
    LoadLibraryA("user32.dll");
    LoadLibraryA("kernel32.dll");
    LoadLibraryA("KernelBase.dll");
    LoadLibraryA("msvcrt.dll");
    LoadLibraryA("gdi32.dll");
    LoadLibraryA("ws2_32.dll");

    auto shell_address = VirtualAlloc(0, sizeof(shellcode::payload), MEM_COMMIT, PAGE_EXECUTE_READWRITE);

    memcpy(shell_address, shellcode::payload, sizeof(shellcode::payload));

    /*
    *(DWORD*)(DWORD(shell_address) + shellcode::rva::myMessageboxa) = (DWORD)MessageBoxA;
    // 32位默认使用cdcel
    typedef DWORD(*RUNSHELLCODE)(
        LPVOID lpThreadParameter
        );
//#ifndef _WIN64
//    reinterpret_cast<RUNSHELLCODE>(reinterpret_cast<char*>(shell_address) +
//        shellcode::rva::fix)((void*)0x9999999);
//#endif // 

    reinterpret_cast<RUNSHELLCODE>(reinterpret_cast<char*>(shell_address) +
        shellcode::rva::ShellcodeEntry)((void*)0x9999999);

    //reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<char *>(shell_address) +
    //                                         shellcode::rva::ShellCodeEntryPoint2)((void *)0x9999999);
    //reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<char *>(shell_address) +
    //                                         shellcode::rva::ShellCodeEntryPoint3)((void *)0x9999999);

    */


    // 32位默认使用cdcel
    typedef DWORD(*RUNSHELLCODE)(
        );

        //reinterpret_cast<RUNSHELLCODE>(reinterpret_cast<char*>(shell_address) +
        //    shellcode::rva::fix)();
    reinterpret_cast<RUNSHELLCODE>(reinterpret_cast<char*>(shell_address) +
        shellcode::rva::first_self_restart)();

    //reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<char *>(shell_address) +
    //                                         shellcode::rva::ShellCodeEntryPoint2)((void *)0x9999999);
    //reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<char *>(shell_address) +
    //                                         shellcode::rva::ShellCodeEntryPoint3)((void *)0x9999999);

    system("pause");
    return 0;
}