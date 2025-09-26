#pragma once
#include "shellcode.h"


SC_EXPORT_DATA(volatile HHOOK, g_HOOK); // 回调函数的返回值

SC_EXPORT_DATA(volatile HWND, g_ffxiv_hwnd);

SC_EXPORT_DATA(volatile __int64, VirtualAllocAddr);

typedef LRESULT(*fCallNextHookEx)(_In_opt_ HHOOK hhk, _In_ int nCode, _In_ WPARAM wParam, _In_ LPARAM lParam);
SC_EXPORT_DATA(volatile fCallNextHookEx, myCallNextHookEx);


typedef BOOL(*fKillTimer)(_In_opt_ HWND hWnd, _In_ UINT_PTR uIDEvent);
typedef UINT_PTR(*fSetTimer)(_In_opt_ HWND hWnd, _In_ UINT_PTR nIDEvent, _In_ UINT uElapse, _In_opt_ TIMERPROC lpTimerFunc);


SC_EXPORT_DATA(volatile fKillTimer, mKillTimer)
SC_EXPORT_DATA(volatile fSetTimer, mSetTimer)
struct pack {
	ULONG64 call;
	ULONG64 rcx;
	ULONG64 rdx;
	ULONG64 r8;
	ULONG64 r9;
	ULONG64 arg1;
	ULONG64 arg2;
	ULONG64 arg3;
	float f1, f2;
	ULONG64 ret;
	ULONG64 status;
};


#define 主线程定时器ID 33368
#define 主线程定时器ID2 33368+1
VOID CALLBACK UnifiedExcuteProc(HWND hwnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime)
{
	mKillTimer(hwnd, idEvent); // 使用 idEvent，更通用

	pack& data = *reinterpret_cast<pack*>(VirtualAllocAddr);

	if (idEvent == 主线程定时器ID)
	{
		using fsend = ULONG64(*)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64);
		fsend fcall = (fsend)data.call;
		data.ret = fcall(data.rcx, data.rdx, data.r8, data.r9, data.arg1, data.arg2, data.arg3);
	}
	else if (idEvent == 主线程定时器ID2)
	{
		using fsend = ULONG64(*)(ULONG64, ULONG64, float, float);
		fsend fcall = (fsend)data.call;
		data.ret = fcall(data.rcx, data.rdx, data.f1, data.f2);
	}
	data.status = 1; 
}

SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam,
	LPARAM lparam) // 接受到消息  处理的位置就在这里  相当于主线程处理
{
	CWPSTRUCT* lpArg = (CWPSTRUCT*)lparam; // 这里对应这SendMessage里面的四个参数

	if (lpArg->hwnd == g_ffxiv_hwnd) // 我们的消息
	{
		switch (lpArg->message)
		{
			case MSGF_USER + 100:
			{
				mSetTimer((HWND)g_ffxiv_hwnd, 主线程定时器ID, 1, UnifiedExcuteProc);
				return 1;
			}
			case MSGF_USER + 101:
			{
				mSetTimer((HWND)g_ffxiv_hwnd, 主线程定时器ID2, 1, UnifiedExcuteProc);
				return 1;
			}
		}
	}
	return myCallNextHookEx(g_HOOK, nCode, wParam, lparam); // 不是我们的消息要让它自己正常的去处理
}
