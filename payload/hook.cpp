#include "shellcode.h"
//#include "hde64.h"

//#include "lazy_importer.hpp"
//#include "xorstr.hpp"
//#include <string>
//extern "C" {
//#pragma function(memset)
//    void* __cdecl memset(void* dest, int value, size_t num) {
//        __stosb(static_cast<unsigned char*>(dest), static_cast<unsigned char>(value), num);
//        return dest;
//    }
//#pragma function(memcpy)
//    void* __cdecl memcpy(void* dest, const void* src, size_t num) {
//        __movsb(static_cast<unsigned char*>(dest), static_cast<const unsigned char*>(src), num);
//        return dest;
//    }
//}
//
//
//SC_EXPORT void initHook() {
//    //DbgPrint("111111111111111111111111111111111111111111111");
//    uint8_t code[] = { 0xE8 ,0x78 ,0x56 ,0x34 ,0x12 };
//    hde64s hs;
//    hde64_disasm(code, &hs);
//    DbgPrint("len :%d", hs.len);
//    //HookHandler();
//
//}

// 发送方全局数据（需固定内存地址）

// SRW锁保护数据访问
struct data{
    SRWLOCK g_dataLock;
    ULONG64 g_sharedData;
};

typedef VOID(WINAPI* fAcquireSRWLockExclusive)(_Inout_ PSRWLOCK);
typedef VOID(WINAPI* fReleaseSRWLockExclusive)(_Inout_ PSRWLOCK);
typedef HANDLE(WINAPI* fOpenEventA)(DWORD, BOOL, LPCSTR);
typedef BOOL(WINAPI* fSetEvent)(HANDLE);
typedef BOOL(WINAPI* fCloseHandle)(HANDLE);
typedef DWORD(WINAPI* fWaitForSingleObject)(HANDLE, DWORD);

// 导出函数指针
SC_EXPORT_DATA(fAcquireSRWLockExclusive, mAcquireSRWLockExclusive)
SC_EXPORT_DATA(fReleaseSRWLockExclusive, mReleaseSRWLockExclusive)
SC_EXPORT_DATA(fOpenEventA, mOpenEventA)
SC_EXPORT_DATA(fSetEvent, mSetEvent)
SC_EXPORT_DATA(fCloseHandle, mCloseHandle)
SC_EXPORT_DATA(fWaitForSingleObject, mWaitForSingleObject)

SC_EXPORT_DATA(data*, p)
SC_EXPORT_DATA(ULONG64, CurPid)

class SRWLockGuard {
public:
    explicit SRWLockGuard(PSRWLOCK lock) : m_lock(lock) {
        if (m_lock && mAcquireSRWLockExclusive) {
            mAcquireSRWLockExclusive(m_lock);
        }
    }

    ~SRWLockGuard() {
        if (m_lock && mReleaseSRWLockExclusive) {
            mReleaseSRWLockExclusive(m_lock);
        }
    }

    SRWLockGuard(const SRWLockGuard&) = delete;
    SRWLockGuard& operator=(const SRWLockGuard&) = delete;

private:
    PSRWLOCK m_lock;
};
void SendData(ULONG64 data) {
    // 获取排他锁
    //mAcquireSRWLockExclusive(&p->g_dataLock);
    // 写入数据
    SRWLockGuard lock(PSRWLOCK(data + 0x1C8));
    p->g_sharedData = data;

    // 触发数据就绪事件
    HANDLE hDataEvent = mOpenEventA(EVENT_MODIFY_STATE, FALSE, "Global\\DataReady");
    if (!hDataEvent) {
        return;
    }
    //if (hDataEvent) {
        mSetEvent(hDataEvent);
        mCloseHandle(hDataEvent);
    //}

    // 等待处理完成
    HANDLE hDoneEvent = mOpenEventA(SYNCHRONIZE, FALSE, "Global\\DataProcessed");
    if (!hDoneEvent) {
        return;
    }
    //if (hDoneEvent) {
        mWaitForSingleObject(hDoneEvent, 100); // 100ms超时
        mCloseHandle(hDoneEvent);
    //}
    // 重置状态
    //mReleaseSRWLockExclusive(&p->g_dataLock);
}
SC_EXPORT_DATA(LPVOID,target)     // 目标函数地址
SC_EXPORT_DATA(BYTE, trampoline[0x20])
//
//SC_EXPORT ULONG64 MyFunction(ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4) {
//    typedef ULONG64(__stdcall* fhookfunc)(ULONG64, ULONG64, ULONG64, ULONG64);
//    fhookfunc inst = (fhookfunc)target;
//    auto ret = inst(a1, a2, a3, a4);
//    auto len = *(PULONG64)(a1 + 0x1f0);
//    if (!len||len<=0x2) {
//        return ret;
//    }
//    
//    auto v218 = *(PULONG64)(a1 + 0x218);
//    /*if (!v218) {
//        return ret;
//    }*/
//    auto v1E8 = *(PULONG64)(a1 + 0x1E8);
//    //if (!v1E8) {
//    //    return ret;
//    //}
//    BYTE* data = reinterpret_cast<BYTE*>(v218 + v1E8);
//    if (data[0] == 0x1 && data[1] == 0xA4){
//        return ret;
//    }
//    if (data[0] == 0x2 && data[1] == 0x79) {
//        if (len <= 0x10) {
//            return ret;
//        }
//    }
//
//    //DbgPrint("%02X%02X  len:%X", data[0] , data[1],len);
//    SendData(a1);
//    return ret;
//}
void processPack(ULONG64 a2) {
    auto len = *(PULONG64)(a2 + 0x1f0);
    if (!len || len <= 0x2) {
        return ;
    }
    auto v218 = *(PULONG64)(a2 + 0x218);
    auto v1E8 = *(PULONG64)(a2 + 0x1E8);
    BYTE* data = reinterpret_cast<BYTE*>(v218 + v1E8);
    if (data[0] == 0x2 && data[1] == 0x7A) {
        return;
    }
    //DbgPrint("%02X%02X  len:%X", data[0] , data[1],len);
    SendData(a2);
}
SC_EXPORT ULONG64 MyFunction(ULONG64 a1, ULONG64 a2, ULONG64 a3, ULONG64 a4) {
    typedef ULONG64(__stdcall* fhookfunc)(ULONG64, ULONG64, ULONG64, ULONG64);
    

    processPack(a2);
    fhookfunc inst = (fhookfunc)target;
    return inst(a1, a2, a3, a4);
}
