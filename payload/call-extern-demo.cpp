#include "shellcode.h"

typedef int (WINAPI **fMessageBoxA)(
    _In_opt_ HWND hWnd,
    _In_opt_ LPCWSTR lpText,
    _In_opt_ LPCWSTR lpCaption,
    _In_ UINT uType);
//SC_EXPORT_DATA(fMessageBoxA,myMessageboxa)

SC_EXPORT_DATA(fMessageBoxA, myMessageboxa)
SC_EXPORT void ShellcodeFunctionCallExternExample(void) {

    //使用系统 API
    (*myMessageboxa)(HWND(0), L"Shellcode Function Call Extern Example", L"Display from shellcode!", MB_OK | MB_TOPMOST);
}

//#ifndef _WIN64
//
//__declspec(naked) uint8_t* getEip()
//{
//    __asm
//    {
//        call NEXT
//        NEXT :
//        pop eax
//            ret
//    }
//}
//
//SC_EXPORT DWORD fix()
//{
//    uint8_t* eax = getEip();
//
//    do
//    {
//        if (eax[0] != 0xDE ||
//            eax[1] != 0xC0 ||
//            eax[2] != 0xAD ||
//            eax[3] != 0xDE
//            )
//        {
//            eax--;
//            continue;
//        }
//        else
//            break;
//
//    } while (true);
//
//    uint8_t* base = eax;
//    eax = getEip();
//
//    do {
//        if (eax[0] != 0xDE ||
//            eax[1] != 0xC0 ||
//            eax[2] != 0xAD ||
//            eax[3] != 0xDE
//            )
//        {
//            eax++;
//            continue;
//        }
//        else
//            break;
//
//    } while (true);
//
//    uint8_t* dir_rel = eax;
//    uint32_t count = *(uint32_t*)(dir_rel + 0x4);
//
//    dir_rel += 0x8;
//
//    if (count > 0)
//    {
//        for (uint32_t i = 0; i < count; i++)
//        {
//            uint32_t* place = (uint32_t*)((*(uint32_t*)dir_rel) + base + 0x4);
//            DbgPrint("place:%X  value:%X", place , (*place + base + 0x4));
//            *place = (uint32_t)(*place + base + 0x4);
//            dir_rel += 0x4;
//        }
//    }
//
//    return 0;
//}
//#endif // 