#include "shellcode.h"


#define CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1/*, f2, f3*/)                                            \
    ((ULONG64(__stdcall *)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, float/*, float, float*/))(       \
        (void *)(call)))((ULONG64)(rcx), (ULONG64)(rdx), (ULONG64)(r8), (ULONG64)(r9), (ULONG64)(arg1),                \
                         (ULONG64)(arg2), (ULONG64)(arg3), (float)(f1)/*, (float)(f2), (float)(f3)*/)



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
    ULONG64 ret;
};
struct pack2 {
	ULONG64 v15;
	ULONG64 加密call;
	ULONG64 RemoteBuffer100;
	ULONG64 Curindex;
	ULONG64 ret;
};

typedef LRESULT(__stdcall* CallNextHookExFunc)(HHOOK, int, WPARAM,LPARAM);
SC_EXPORT_DATA(volatile CallNextHookExFunc, call_next_hook_ex)


using LockFunction = void (*)(uint64_t);
using fsend = ULONG64(*)(ULONG64, ULONG64, ULONG64, ULONG64);
using fdes = void(*)(ULONG64, ULONG64, ULONG64, ULONG64);
SC_EXPORT_DATA(volatile LockFunction, mylock)
SC_EXPORT_DATA(volatile LockFunction, myunlock)
SC_EXPORT_DATA(volatile fsend, mysend)

// 通过作用域守卫自动管理锁生命周期
class ScopedLock {
public:
	ScopedLock(LockFunction lockFunc, LockFunction unlockFunc, uint64_t lockHandle)
		: unlockFunc_(unlockFunc), handle_(lockHandle) {
			lockFunc(handle_);
	}

	~ScopedLock() {
			unlockFunc_(handle_);
	}

private:
	LockFunction unlockFunc_;
	uint64_t handle_;
};
//
//SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam,
//                             LPARAM lparam) // 接受到消息  处理的位置就在这里  相当于主线程处理
//{
//    CWPSTRUCT *lpArg = (CWPSTRUCT *)lparam; // 这里对应这SendMessage里面的四个参数
//	//处理按键逻辑();
//    if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == MSGF_USER+100) // 我们的消息
//    {
//        pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
//        auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1,myret] = data;
//        ULONG64 ret = CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3,f1);
//        *(ULONG64 *)((ULONG64)lpArg->lParam + offsetof(pack, ret)) = ret;
//        return 1;
//	}
//	if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == MSGF_USER + 101) // 我们的消息
//	{
//        pack2& data = *reinterpret_cast<pack2*>(lpArg->lParam);
//		auto& [v15, 加密call, RemoteBuffer100, Curindex,  myret] = data;
//		ScopedLock guard(mylock, myunlock, v15+0x1c8);
//
//		auto v8 = *(PULONG64)(v15 + 0x138);
//
//		auto rcx = *(PULONG64)(v8 + 8);
//		rcx += 8;
//		//auto rax = *(PULONG64)(rcx);
//		//auto mycall = *(PULONG64)(rax + 0x40);
//		auto a4 = Curindex;
//		auto v8_1 = *(PULONG64)(rcx + 0x30);
//		auto v9 = rcx + 0x20;
//		if (v8_1 <= a4) {
//			*(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack2, ret)) = 0;
//			return 1;
//		}
//		if (v8_1 != 0)
//		{
//			auto v10 = v8_1;
//			if (a4 < v8_1) {
//				v10 = a4;
//			}
//			auto temp2 = *(PULONG64)(rcx + 0x28) + *(PULONG64)(v9)-v8_1;
//			fdes inst = fdes(加密call);
//			inst(
//				RemoteBuffer100,
//				RemoteBuffer100,
//				temp2,
//				v10
//			);
//			auto writevalue = v8_1 - v10;
//			*(PULONG64)(rcx + 0x30) = writevalue;
//			myret = mysend(*(ULONG64*)(v15), RemoteBuffer100, Curindex, 0);
//		}
//		//*(PULONG64)rcx_30 =( v8_1 - v10);
//		//myret = ((ULONG64(*)(ULONG64, ULONG64, ULONG64, ULONG64))mysend)(
//		//	readr15,
//		//	RemoteBuffer100,
//		//	Curindex,
//		//	0);
//		*(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack2, ret)) = myret;
//		return 1;
//	}
//    //处理开关
//	//auto call_next_hook_ex = LI_FN(CallNextHookEx).in(LI_MODULE("user32.dll").cached());
//
//    return call_next_hook_ex(g_HOOK, nCode, wParam, lparam); // 不是我们的消息要让它自己正常的去处理
//}

SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam,
	LPARAM lparam) // 接受到消息  处理的位置就在这里  相当于主线程处理
{
	CWPSTRUCT* lpArg = (CWPSTRUCT*)lparam; // 这里对应这SendMessage里面的四个参数
	//处理按键逻辑();
	if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == MSGF_USER + 100) // 我们的消息
	{
		pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
		auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, myret] = data;
		ULONG64 ret = CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1);
		*(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack, ret)) = ret;
		return 1;
	}
	if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == MSGF_USER + 101) // 我们的消息
	{
		pack2& data = *reinterpret_cast<pack2*>(lpArg->lParam);
		auto& [v15, 加密call, RemoteBuffer100, Curindex, myret] = data;
		ScopedLock guard(mylock, myunlock, v15 + 0x1c8);
		auto a1_1 = v15;
		auto v8 = *(ULONG64*)(a1_1 + 0x138);
		if (v8) {
			(*(void(__fastcall**)(__int64, __int64, __int64, __int64))(*(ULONG64*)v8
				+ 8i64))(// 加密上层
					v8,
					RemoteBuffer100,
					RemoteBuffer100,
					Curindex);

			myret = mysend(*(ULONG64*)(v15), RemoteBuffer100, Curindex, 0);
		}
		//*(PULONG64)rcx_30 =( v8_1 - v10);
		//myret = ((ULONG64(*)(ULONG64, ULONG64, ULONG64, ULONG64))mysend)(
		//	readr15,
		//	RemoteBuffer100,
		//	Curindex,
		//	0);
		*(ULONG64*)((ULONG64)lpArg->lParam + offsetof(pack2, ret)) = 1;
		return 1;
	}

	if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == MSGF_USER + 102) {

	}
	//处理开关
	//auto call_next_hook_ex = LI_FN(CallNextHookEx).in(LI_MODULE("user32.dll").cached());

	return call_next_hook_ex(g_HOOK, nCode, wParam, lparam); // 不是我们的消息要让它自己正常的去处理
}

//typedef LRESULT(__stdcall* oldfunc)(ULONG64);
//SC_EXPORT_DATA(volatile oldfunc, oldaddr);
//SC_EXPORT_DATA(volatile __int64, openwudi);
//
//#define _QWORD __int64
//
//__int64 __fastcall sub_1B0920(__int64 a1) {
//    __int64 temp = *(unsigned __int8*)(a1 + 0x30);
//    return temp;
//}
//__int64 __fastcall sub_1B0930(__int64 a1) {
//    __int64 temp = *(unsigned __int8*)(a1 + 0xD0);
//    if (temp != 1) {
//        if (openwudi == 0)
//        {
//            *(unsigned __int8*)(a1 + 0xD0) = 1;
//        }
//    }
//    return temp;
//}
//SC_EXPORT ULONG64 hookcall(ULONG64 inputParam) {
//    if (*(_QWORD*)(inputParam + 0x3988)) {
//        __int64 pointer1 = *(_QWORD*)(inputParam + 0x3988);
//        int counter1 = 0;
//        __int64 pointer2 = *(_QWORD*)(pointer1 + 0x50);
//        if ((int)((*(_QWORD*)(pointer1 + 0x58) - pointer2) / 0x120) > 0) {
//            do {
//                __int64 tempPointer = pointer2 + 0x120i64 * counter1;
//                if ((unsigned __int8)sub_1B0920(tempPointer) && (unsigned __int8)sub_1B0930(tempPointer) != 1) {
//
//                }
//                pointer2 = *(_QWORD*)(pointer1 + 80);
//                ++counter1;
//            } while (counter1 < (int)((*(_QWORD*)(pointer1 + 0x58) - pointer2) / 0x120));
//        }
//    }
//    return oldaddr(inputParam);
//}