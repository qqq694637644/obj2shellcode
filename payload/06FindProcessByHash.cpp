#include "Common.h"
#include "shellcode.h"



typedef int (*pHashEncode)(const char* data);
SC_EXPORT_DATA(pHashEncode, import_HashEncode)

SC_EXPORT BOOL export_FindProcessByHash(int processNameHash, PSCENV pEnv) {


    // 检查函数指针是否有效
    if (!pEnv->m_pfnCreateToolhelp32Snapshot || !pEnv->m_pfnProcess32First || !pEnv->m_pfnProcess32Next) {
        return FALSE;
    }

    // 创建进程快照
    HANDLE hProcessSnap = pEnv->m_pfnCreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnap == INVALID_HANDLE_VALUE) {
        return FALSE;
    }

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    // 获取第一个进程信息
    if (!pEnv->m_pfnProcess32First(hProcessSnap, &pe32)) {
        //std::cerr << "Process32First失败" << std::endl;
        pEnv->m_pfnCloseHandle(hProcessSnap);
        return FALSE;
    }

    // 遍历进程列表
    do {
        // 比较进程名的哈希值
        if (import_HashEncode(pe32.szExeFile) == processNameHash) {
            //std::cout << "找到进程: " << pe32.szExeFile << " (PID: " << pe32.th32ProcessID << ")" << std::endl;
            pEnv->m_pfnCloseHandle(hProcessSnap);
            return TRUE;
        }
    } while (pEnv->m_pfnProcess32Next(hProcessSnap, &pe32));

    pEnv->m_pfnCloseHandle(hProcessSnap);
    //std::cout << "未找到指定进程" << std::endl;
    return FALSE;
}