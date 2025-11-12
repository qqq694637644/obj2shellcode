#include "shellcode.h"
#include "Common.h"

HMODULE GetKernel32Base();
//FARPROC MyGetProcAddress(HMODULE hDll, char* szFuncName);
//
//int MyStrCmp(char* pDst, char* pSrc);
//
//
//int HashEncode(const char* data) {
//	DWORD hash = 0x35;
//	while (*data) {
//		hash += *data++ + (hash << 1);  // 遍历字符数组直到遇到 '\0'
//	}
//	return hash;
//}

typedef LPVOID (*pimport_FindHash)(HANDLE hand, int hash);
SC_EXPORT_DATA(pimport_FindHash, import_FindHash)

SC_EXPORT void WINAPI export_InitEnv(PSCENV pEnv)
{
	//CreateFileA : 0xfd0820
	//LockFileEx : 0x56a387
	//UnlockFileEx : 0x32726c4
	//CloseHandle : 0xfc97a3
	//DeleteFileA : 0xfadcd5
	//CreateToolhelp32Snapshot:0x2571ab35
	//Process32FirstW : 0x541396f8
	//Process32NextW : 0x1c0689c3
	//_wcsicmp : 0xa5f6a
	//WaitForSingleObject:0xaf757dae
	//GetCurrentThread:0xf07b18ee
	//Process32First:0x1c06878b
	//Process32Next : 0x9578324
	//_stricmp : 0xa63d8
	//wcscmp:0x13888
	//GetUserDefaultLocaleName:0xca4ac7ba
	//GetTimeZoneInformation:0xdfa0db4a
	//GetUserDefaultUILanguage:0xca48efe5
	//CreateProcessA:0x1ab05617
	//Wow64DisableWow64FsRedirection:0xe8235c46
	//memset:0x12f86

	//拿kernel32的地址
	HMODULE hKernel32 = GetKernel32Base();
	//pEnv->m_pfnGetProcAddress = (PFN_GetProcAddress)MyGetProcAddress(hKernel32, sz_GetProcAddress);
	pEnv->m_pfnLoadLibraryA = (PFN_LoadLibraryA)import_FindHash(hKernel32, 0x30aa4dd);// (PFN_LoadLibraryA)pEnv->m_pfnGetProcAddress(hKernel32, sz_LoadLibraryA);
	pEnv->m_pfnVirtualAlloc = (PFN_VirtualAlloc)import_FindHash(hKernel32, 0x3283c47);//pEnv->m_pfnGetProcAddress(hKernel32, sz_VirtualAlloc);
	//pEnv->m_pGetCurrentThread = (PFN_GetCurrentThread)import_FindHash(hKernel32, 0xf07b18ee);
	//pEnv->m_pWaitForSingleObject = (PFN_WaitForSingleObject)import_FindHash(hKernel32, 0xaf757dae);
	pEnv->m_pfnCreateFileA = (PFN_CreateFileA)import_FindHash(hKernel32, 0xfd0820);
	pEnv->m_pfnGetFileSize = (PFN_GetFileSize)import_FindHash(hKernel32, 0xfd441a);
	pEnv->m_pfnReadFile = (PFN_ReadFile)import_FindHash(hKernel32, 0x9b2eb);


	//拿user32的地址
	char sz_user32[] = { 'u','s','e','r','3','2','\0' };
	HMODULE hUser32 = pEnv->m_pfnLoadLibraryA(sz_user32);
	pEnv->m_pfnMessageBoxA = (PFN_MessageBoxA)import_FindHash(hUser32, 0x103f598);//pEnv->m_pfnGetProcAddress(hUser32, sz_MessageBoxA);


	char sz_shell32[] = { 's','h','e','l','l','3','2','\0' };
	HMODULE hShell32 = pEnv->m_pfnLoadLibraryA(sz_shell32);
	//char sz_SHGetFolderPathA[] = { 'S','H','G','e','t','F','o','l','d','e','r','P','a','t','h','A','\0' };
	pEnv->m_pfnSHGetFolderPathA = (PFN_SHGetFolderPathA)import_FindHash(hShell32, 0xef1bfa4a);//pEnv->m_pfnGetProcAddress(hShell32, sz_SHGetFolderPathA);
}

//拿kernel32模块基址
HMODULE GetKernel32Base()
{
	HMODULE hKer32 = NULL;
	__asm
	{
		mov eax, fs: [0x18] ; //TEB
		mov eax, [eax + 0x30]; //PEB
		mov eax, [eax + 0x0C];//_PEB_LDR_DATA
		mov eax, [eax + 0x0C];  // _LIST_ENTRY 主模块
		mov eax, [eax]
			mov eax, [eax]
			mov eax, dword ptr[eax + 0x18];// KERNEL32基址
		mov hKer32, eax
	}
	return hKer32;
}