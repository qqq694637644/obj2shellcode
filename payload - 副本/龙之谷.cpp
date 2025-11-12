#include "shellcode.h"
extern "C" void __cdecl __chkstk()
{
	// 在Shellcode环境中，我们假定栈是足够的，
	// 或者我们自己通过其他方式保证了栈的安全。
	// 因此这里可以是一个空函数。
}
SC_EXPORT_DATA(volatile HHOOK, g_HOOK)// 回调函数的返回值

SC_EXPORT_DATA(volatile HWND, g_ffxiv_hwnd)
struct pack {
	ULONG64 call;
	ULONG64 rcx;
	ULONG64 rdx;
	ULONG64 r8;
	ULONG64 r9;
	ULONG64 arg1;
	ULONG64 arg2;
	ULONG64 arg3;
	float xmm1;
	float xmm2;
	ULONG64 ret;
};

typedef LRESULT(__stdcall* CallNextHookExFunc)(HHOOK, int, WPARAM, LPARAM);
SC_EXPORT_DATA(volatile CallNextHookExFunc, call_next_hook_ex)


// 引入一个全局的、易变的、但我们能控制其值的变量
volatile int selector = 123;

SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam, LPARAM lparam)
{
    CWPSTRUCT* lpArg = (CWPSTRUCT*)lparam;

    // 创建一个不透明谓词。
    // 编译器无法在编译时确定 (selector * selector) % 3 的结果，
    // 但我们知道它永远不会是3，所以 case 3 永远不会执行。
    // 这会强制生成一个switch结构，极大地干扰IDA的分析。
    int dispatch = (selector * selector) % 3;

    switch (dispatch)
    {
    case 0:
        // 垃圾代码块1
        selector += 1;
        break;
    case 1:
        // 垃圾代码块2
        selector -= 1;
        break;
    case 3: // 永远不会执行，但会生成代码路径
        return call_next_hook_ex(g_HOOK, nCode, wParam, lparam);

    default: // 真实的逻辑放在这里
        if (lpArg->hwnd == g_ffxiv_hwnd)
        {
            if (lpArg->message == MSGF_USER + 100)
            {
                pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
                auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2, myret] = data;

                using fsend = ULONG64(*)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, float, float);
                fsend fcall = (fsend)call;
                myret = fcall(rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2);
                *(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack, ret)) = myret;
                return 1;
            }

            if (lpArg->message == MSGF_USER + 101)
            {
                pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
                auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2, myret] = data;

                using fsend = ULONG64(*)(ULONG64, ULONG64, float, float);
                fsend fcall = (fsend)call;
                myret = fcall(rcx, rdx, f1, f2);
                *(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack, ret)) = myret;
                return 1;
            }
        }
        break; // break default
    }

    // 将原始的else路径放在最后
    return call_next_hook_ex(g_HOOK, nCode, wParam, lparam);
}