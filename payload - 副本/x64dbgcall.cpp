//#include "shellcode.h"
//
//#define CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3/*, f1, f2, f3*/)                                            \
//    ((ULONG64(__stdcall *)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64/*, float, float, float*/))(       \
//        (void *)(call)))((ULONG64)(rcx), (ULONG64)(rdx), (ULONG64)(r8), (ULONG64)(r9), (ULONG64)(arg1),                \
//                         (ULONG64)(arg2), (ULONG64)(arg3)/*, (float)(f1), (float)(f2), (float)(f3)*/)
//SC_EXPORT_DATA(volatile ULONG64, rcx)
//SC_EXPORT_DATA(volatile ULONG64, rdx)
//SC_EXPORT_DATA(volatile ULONG64, r8)
//SC_EXPORT_DATA(volatile ULONG64, r9)
//SC_EXPORT_DATA(volatile ULONG64, call)
//SC_EXPORT_DATA(volatile ULONG64, arg1)
//SC_EXPORT_DATA(volatile ULONG64, arg2)
//SC_EXPORT_DATA(volatile ULONG64, arg3)
//SC_EXPORT_DATA(volatile ULONG64, ret)
//SC_EXPORT_DATA(volatile ULONG64, IsMsgBox)
//
//SC_EXPORT void wincallback()
//{
//    if (call != 0) {
//        ret = CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3);
//    }
//    if (IsMsgBox == 0) {
//        LI_FN(MessageBoxA)(HWND(0), "", "Display from shellcode", MB_OK);
//    }
//    return;
//}
//
//
////#define 主线程定时器ID 33368
////VOID CALLBACK ExcuteProc(HWND hwnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime)
////{
////    LI_FN(KillTimer)(hwnd, 主线程定时器ID);
////}
////
////SC_EXPORT void wincallback()
////{
////    LI_FN(SetTimer)((HWND)hwnd, 主线程定时器ID, 1, ExcuteProc);
////    LI_FN(MessageBoxA)(HWND(0), "", "Display from shellcode", MB_OK);
////    return;
////}