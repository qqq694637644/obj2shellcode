#pragma once
#include "shellcode.h"


SC_EXPORT_DATA(volatile HHOOK, g_HOOK); // 回调函数的返回值

SC_EXPORT_DATA(volatile HWND, g_ffxiv_hwnd);

SC_EXPORT_DATA(volatile __int64, VirtualAllocAddr);

SC_EXPORT_DATA(volatile ULONG , init);

typedef BOOL (*fOpenClipboard)(_In_opt_ HWND hWndNewOwner);
SC_EXPORT_DATA(volatile fOpenClipboard, myOpenClipboard);

typedef BOOL (*fEmptyClipboard)(VOID);
SC_EXPORT_DATA(volatile fEmptyClipboard, myEmptyClipboard);

typedef HGLOBAL (*fGlobalAlloc)(_In_ UINT uFlags, _In_ SIZE_T dwBytes);
SC_EXPORT_DATA(volatile fGlobalAlloc, myGlobalAlloc);

typedef BOOL (*fCloseClipboard)(VOID);
SC_EXPORT_DATA(volatile fCloseClipboard, myCloseClipboard);

typedef LPVOID(*fGlobalLock)(_In_ HGLOBAL hMem);
SC_EXPORT_DATA(volatile fGlobalLock, myGlobalLock);

typedef LPVOID(*fGlobalUnlock)(_In_ HGLOBAL hMem);
SC_EXPORT_DATA(volatile fGlobalUnlock, myGlobalUnlock);

typedef HANDLE (*fSetClipboardData)(_In_ UINT uFormat, _In_opt_ HANDLE hMem);
SC_EXPORT_DATA(volatile fSetClipboardData, mySetClipboardData);

typedef LPVOID (*fVirtualAlloc)(_In_opt_ LPVOID lpAddress, _In_ SIZE_T dwSize, _In_ DWORD flAllocationType,
                             _In_ DWORD flProtect);
SC_EXPORT_DATA(volatile fVirtualAlloc, myVirtualAlloc);

typedef LRESULT (*fCallNextHookEx)(_In_opt_ HHOOK hhk, _In_ int nCode, _In_ WPARAM wParam, _In_ LPARAM lParam);
SC_EXPORT_DATA(volatile fCallNextHookEx, myCallNextHookEx);

//
//#define CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2, f3)                                            \
//    ((ULONG64(__stdcall *)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, float, float, float))(       \
//        (void *)(call)))((ULONG64)(rcx), (ULONG64)(rdx), (ULONG64)(r8), (ULONG64)(r9), (ULONG64)(arg1),                \
//                         (ULONG64)(arg2), (ULONG64)(arg3), (float)(f1), (float)(f2), (float)(f3))

#define CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3)                                            \
    ((ULONG64(__stdcall *)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64))(       \
        (void *)(call)))((ULONG64)(rcx), (ULONG64)(rdx), (ULONG64)(r8), (ULONG64)(r9), (ULONG64)(arg1),                \
                         (ULONG64)(arg2), (ULONG64)(arg3))


#define CALL_FUNCTION_arg2(call, rcx, rdx)                                            \
    ((ULONG64(__stdcall *)(ULONG64, ULONG64))(       \
        (void *)(call)))((ULONG64)(rcx), (ULONG64)(rdx))
extern "C" {
#pragma function(memcpy)
    void *__cdecl memcpy(void *dest, const void *src, size_t num) {
        __movsb(static_cast<unsigned char *>(dest), static_cast<const unsigned char *>(src), num);
        return dest;
    }
}

 char * ULongToString(ULONG64 value, char *buffer, int radix) {
         char    *p        = buffer;
         char    *firstdig = buffer;
         char     temp;
         unsigned digval;

         while (value) {
             digval = (unsigned)(value % radix);
             value /= radix;

             if (digval > 9) {
                 *p++ = (char)(digval - 10 + 'a');
             } else {
                 *p++ = (char)(digval + '0');
             }
         }

         *p-- = '\0';

         do {
             temp      = *p;
             *p        = *firstdig;
             *firstdig = temp;
             --p;
             ++firstdig;
         } while (firstdig < p);

         return buffer;
 }
bool write_cli(char* text) {
    if (!myOpenClipboard(nullptr)) {
        return false;
    }

    // 清空剪贴板
    myEmptyClipboard();

    // 分配全局内存，为剪贴板文本腾出空间
    HGLOBAL hGlobal = myGlobalAlloc(GMEM_MOVEABLE, strlen(text) + 1);
    if (!hGlobal) {
        myCloseClipboard();
        return false;
    }

    // 锁定内存，准备复制文本
    char *pGlobal = (char *)myGlobalLock(hGlobal);
    memcpy(pGlobal, text, strlen(text) + 1);

    // 解锁内存
    myGlobalUnlock(hGlobal);

    // 将文本放置到剪贴板
    if (!mySetClipboardData(CF_TEXT, hGlobal)) {
        myCloseClipboard();
        return false;
    }
    // 关闭剪贴板
    myCloseClipboard();

    return true;
}


#define initMsg         MSGF_USER + 10001
#define load_pcall_Msg  MSGF_USER + 10002
#define normalMsg       MSGF_USER + 10003

struct pack {
    ULONG64 call;
    ULONG64 rcx;
    ULONG64 rdx;
    ULONG64 r8;
    ULONG64 r9;
    ULONG64 arg1;
    ULONG64 arg2;
    ULONG64 arg3;
    float f1, f2, f3;
    ULONG64 ret;
};

struct pack2 {
    ULONG64 lua_code_str;
    ULONG64 lua_code_len;
    ULONG64 has_ret;
    ULONG64 result;
    ULONG64 ret_Str_Ptr;
    double ret_number;
};
typedef int (*fluaL_loadbufferx)(ULONG64 L, ULONG64 buff, size_t size,
   const char* name, const char* mode);
typedef  int (*flua_pcallk)(ULONG64 L, int nargs, int nresults, int errfunc,
    ULONG64 ctx, ULONG64 k);
typedef char* (*flua_tolstring)(ULONG64 L, int idx, ULONG64 len);
typedef void (*flua_settop)(ULONG64 L, int idx);
typedef double (*flua_tonumberx)(ULONG64 L, int idx, ULONG64 pisnum);
typedef BOOL(*fKillTimer)(_In_opt_ HWND hWnd, _In_ UINT_PTR uIDEvent);
typedef UINT_PTR (*fSetTimer)(_In_opt_ HWND hWnd,_In_ UINT_PTR nIDEvent,_In_ UINT uElapse,_In_opt_ TIMERPROC lpTimerFunc);
typedef VOID(*fSleep)(_In_ DWORD dwMilliseconds);

SC_EXPORT_DATA(volatile fluaL_loadbufferx, luaL_loadbufferx)
SC_EXPORT_DATA(volatile flua_pcallk, lua_pcallk)
SC_EXPORT_DATA(volatile flua_settop, lua_settop)
SC_EXPORT_DATA(volatile flua_tolstring, lua_tolstring)
SC_EXPORT_DATA(volatile flua_tonumberx, lua_tonumberx)
SC_EXPORT_DATA(volatile ULONG64, lua_state_rcx)

SC_EXPORT_DATA(volatile fKillTimer, mKillTimer)
SC_EXPORT_DATA(volatile fSetTimer, mSetTimer)

#define lua_pop(L,n)		lua_settop(L, -(n)-1)
#define lua_tostring(L,i)	lua_tolstring(L, (i), NULL)
#define lua_tonumber(L,i)	lua_tonumberx(L,(i),NULL)


#define 主线程定时器ID 33368
VOID CALLBACK ExcuteProc(HWND hwnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime)
{
    mKillTimer(hwnd, 主线程定时器ID);
    pack2& data = *reinterpret_cast<pack2*>(VirtualAllocAddr);
    auto& [lua_code_str, lua_code_len, has_ret, result, ret_Str_Ptr, ret_number] = data;
    ULONG64 ret = 0;
    if (luaL_loadbufferx(lua_state_rcx, lua_code_str, lua_code_len, "line", 0) || lua_pcallk(lua_state_rcx, 0, has_ret, 0, 0, 0)) {
        ret_Str_Ptr = (ULONG64)lua_tostring(lua_state_rcx, -1);
        lua_pop(lua_state_rcx, 1);
        ret = -1;
    }
    else {
        if (has_ret != 0) {
            ret_Str_Ptr = (ULONG64)lua_tostring(lua_state_rcx, -2);
            ret_number = lua_tonumber(lua_state_rcx, -1);
            lua_pop(lua_state_rcx, 2);
        }
        ret = 1;
    }
    data.result = ret;
    data.ret_Str_Ptr = ret_Str_Ptr;
    data.ret_number = ret_number;
}

SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam,
                             LPARAM lparam) // 接受到消息  处理的位置就在这里  相当于主线程处理
{
    CWPSTRUCT *lpArg = (CWPSTRUCT *)lparam; // 这里对应这SendMessage里面的四个参数

    if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == initMsg) {
        __int64 ptr      = (__int64)myVirtualAlloc(LPVOID(0), 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        *(PULONG64)(ptr) = 0;
        *(PULONG64)(ptr + 0x1000) = 0;
        *(PULONG64)(ptr + 0x2000) = 0;
             char        buf[65];
           char* str = ULongToString(ptr, buf, 10);
           write_cli(str);
           return 1;
    }

    if (lpArg->hwnd == g_ffxiv_hwnd) // 我们的消息
    {
        switch (lpArg->message)
        {/*
            case normalMsg:
            {
                pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
                auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2, f3, myret] = data;
                ULONG64 ret = CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3);
                data.ret = ret;
                return 1;
            }*/
			case load_pcall_Msg:
            {
                //pack2& data = *reinterpret_cast<pack2*>(lpArg->lParam);
                //auto& [lua_code_str, lua_code_len, has_ret, result,ret_Str_Ptr,ret_number] = data;
                //DbgPrint("lua_state_rcx%p lua_code_str:%p lua_code_len:%p has_ret:%p", lua_state_rcx,lua_code_str, lua_code_len, has_ret);
                //ULONG64 ret = 0;
                //if (luaL_loadbufferx(lua_state_rcx, lua_code_str, lua_code_len, "line", 0) ||lua_pcallk(lua_state_rcx, 0, has_ret, 0, 0, 0)) {
                //    ret_Str_Ptr = (ULONG64)lua_tostring(lua_state_rcx, -1);
                //    lua_pop(lua_state_rcx, 1);
                //    ret = -1;
                //}
                //else {
                //    if(has_ret!=0) {
                //        ret_Str_Ptr = (ULONG64)lua_tostring(lua_state_rcx, -2);
                //        ret_number = lua_tonumber(lua_state_rcx, -1);
                //        lua_pop(lua_state_rcx, 2);
                //    }
                //    ret = 1;
                //}
                //data.result = ret;
                //data.ret_Str_Ptr = ret_Str_Ptr;
                //data.ret_number = ret_number;
                mSetTimer((HWND)g_ffxiv_hwnd, 主线程定时器ID, 1, ExcuteProc);
                return 1;
            }
        }
    }

    return myCallNextHookEx(g_HOOK, nCode, wParam, lparam); // 不是我们的消息要让它自己正常的去处理
}
//
//
//SC_EXPORT LRESULT CALLBACK wincallback(int nCode, WPARAM wParam,
//    LPARAM lparam) // 接受到消息  处理的位置就在这里  相当于主线程处理
//{
//    CWPSTRUCT* lpArg = (CWPSTRUCT*)lparam; // 这里对应这SendMessage里面的四个参数
//    if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == initMsg) {
//        __int64 ptr = (__int64)myVirtualAlloc(LPVOID(0), 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
//        *(PULONG64)(ptr) = 0;
//        *(PULONG64)(ptr + 0x1000) = 0;
//        *(PULONG64)(ptr + 0x2000) = 0;
//        char        buf[65];
//        char* str = ULongToString(ptr, buf, 10);
//        write_cli(str);
//        return 1;
//    }
//
//    if (lpArg->hwnd == g_ffxiv_hwnd && lpArg->message == normalMsg) // 我们的消息
//    {
//        pack& data = *reinterpret_cast<pack*>(lpArg->lParam);
//        auto& [call, rcx, rdx, r8, r9, arg1, arg2, arg3, f1, f2, f3, myret] = data;
//        ULONG64 ret = CALL_FUNCTION(call, rcx, rdx, r8, r9, arg1, arg2, arg3);
//        data.ret = ret;
//        return 1;
//    }
//    return myCallNextHookEx(g_HOOK, nCode, wParam, lparam); // 不是我们的消息要让它自己正常的去处理
//}

