#pragma once
#include "shellcode.h"

// 定义一个函数指针类型，假设目标函数接收 6 个 uint64_t 参数并返回 uint64_t
typedef uint64_t(* TargetFunctionType)(
    uint64_t param1,
    uint64_t param2,
    uint64_t param3,
    uint64_t param4,
    uint64_t param5,
    uint64_t param6
    );


SC_EXPORT_DATA(volatile uint64_t, param1_val)
SC_EXPORT_DATA(volatile uint64_t, param2_val)
SC_EXPORT_DATA(volatile uint64_t, param3_val)
SC_EXPORT_DATA(volatile uint64_t, param4_val)
SC_EXPORT_DATA(volatile uint64_t, param5_val)
SC_EXPORT_DATA(volatile uint64_t, param6_val)
SC_EXPORT_DATA(volatile TargetFunctionType, target_function_addr)

SC_EXPORT_DATA(volatile PULONG64, ret_value)
SC_EXPORT_DATA(volatile PULONG64, completion_flag)

#define 主线程定时器ID 33368
VOID CALLBACK ExcuteProc(HWND hwnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime) {
    LI_FN(KillTimer)(hwnd, 主线程定时器ID);

    uint64_t return_value = target_function_addr(
        param1_val,
        param2_val,
        param3_val,
        param4_val,
        param5_val,
        param6_val
    );
    *ret_value = return_value;
    *completion_flag = 1;
}
SC_EXPORT uint64_t kShellCode_equivalent() {
    //return return_value; // 结果在 RAX 中返回
    HWND hwnd = LI_FN(FindWindowA)("DRAGONNEST", "DragonNest");
    LI_FN(SetTimer)((HWND)hwnd, 主线程定时器ID, 1, ExcuteProc);
    return 1;
}
