#pragma once
#include <Windows.h>

struct Mysockaddr_in {
	short   sin_family;
	unsigned short sin_port;
	in_addr sin_addr;
	char    sin_zero[8];
};

// 添加Toolhelp32所需常量
#ifndef TH32CS_SNAPPROCESS
#define TH32CS_SNAPPROCESS 0x00000002
#endif

typedef struct tagPROCESSENTRY32
{
	DWORD   dwSize;
	DWORD   cntUsage;
	DWORD   th32ProcessID;          // this process
	ULONG_PTR th32DefaultHeapID;
	DWORD   th32ModuleID;           // associated exe
	DWORD   cntThreads;
	DWORD   th32ParentProcessID;    // this process's parent process
	LONG    pcPriClassBase;         // Base priority of process's threads
	DWORD   dwFlags;
	CHAR    szExeFile[MAX_PATH];    // Path
} MyPROCESSENTRY32;

// 函数指针类型定义
typedef int (WINAPI* PFN_MessageBoxA)(HWND, LPCSTR, LPCSTR, UINT);
typedef HMODULE(WINAPI* PFN_LoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI* PFN_GetProcAddress)(HMODULE, LPCSTR);
typedef LPVOID(WINAPI* PFN_VirtualAlloc)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL(WINAPI* PFN_VirtualFree)(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);

typedef HANDLE(WINAPI* PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef DWORD(WINAPI* PFN_GetFileSize)(HANDLE, LPDWORD);
typedef BOOL(WINAPI* PFN_ReadFile)(
	_In_ HANDLE,
	_Out_writes_bytes_to_opt_(nNumberOfBytesToRead, *lpNumberOfBytesRead) __out_data_source(FILE) LPVOID,
	_In_ DWORD,
	_Out_opt_ LPDWORD,
	_Inout_opt_ LPOVERLAPPED);

// 新增的函数指针类型
typedef VOID(WINAPI* PFN_GetSystemDirectoryA)(LPSTR lpBuffer, UINT uSize);
typedef VOID(WINAPI* PFN_GetEnvironmentVariableA)(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize);
typedef BOOL(WINAPI* PFN_CreateProcessA)(
	LPCSTR lpApplicationName,
	LPSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCSTR lpCurrentDirectory,
	LPSTARTUPINFOA lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation);
typedef LPVOID(WINAPI* PFN_VirtualAllocEx)(
	HANDLE hProcess,
	LPVOID lpAddress,
	SIZE_T dwSize,
	DWORD flAllocationType,
	DWORD flProtect);
typedef HANDLE(WINAPI* PFN_CreateRemoteThread)(
	HANDLE hProcess,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	SIZE_T dwStackSize,
	LPTHREAD_START_ROUTINE lpStartAddress,
	LPVOID lpParameter,
	DWORD dwCreationFlags,
	LPDWORD lpThreadId);
typedef BOOL(WINAPI* PFN_WriteProcessMemory)(
	HANDLE hProcess,
	LPVOID lpBaseAddress,
	LPCVOID lpBuffer,
	SIZE_T nSize,
	SIZE_T* lpNumberOfBytesWritten);
typedef BOOL(WINAPI* PFN_ResumeThread)(HANDLE hThread);
typedef BOOL(WINAPI* PFN_CloseHandle)(HANDLE hObject);

typedef BOOL(WINAPI* PFN_VirtualFreeEx)(
	HANDLE hProcess,
	LPVOID lpAddress,
	SIZE_T dwSize,
	DWORD dwFreeType);

// 新增函数指针类型-进程枚举和Wow64重定向
typedef BOOL(WINAPI* PFN_Wow64DisableWow64FsRedirection)(PVOID* OldValue);
typedef BOOL(WINAPI* PFN_Wow64RevertWow64FsRedirection)(PVOID OldValue);
typedef HANDLE(WINAPI* PFN_CreateToolhelp32Snapshot)(DWORD dwFlags, DWORD th32ProcessID);
typedef BOOL(WINAPI* PFN_Process32First)(HANDLE hSnapshot, MyPROCESSENTRY32* lppe);
typedef BOOL(WINAPI* PFN_Process32Next)(HANDLE hSnapshot, MyPROCESSENTRY32* lppe);
typedef VOID(WINAPI* PFN_Sleep)(DWORD dwMilliseconds);
typedef HANDLE(WINAPI* PFN_CreateMutexA)(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCSTR lpName);
typedef DWORD(WINAPI* PFN_GetLastError)(VOID);


typedef SC_HANDLE(WINAPI* PFN_OpenSCManagerA)
(
	_In_opt_        LPCSTR                lpMachineName,
	_In_opt_        LPCSTR                lpDatabaseName,
	_In_            DWORD                   dwDesiredAccess
	);

typedef SC_HANDLE(WINAPI* PFN_CreateServiceA)
(
	_In_        SC_HANDLE    hSCManager,
	_In_        LPCSTR     lpServiceName,
	_In_opt_    LPCSTR     lpDisplayName,
	_In_        DWORD        dwDesiredAccess,
	_In_        DWORD        dwServiceType,
	_In_        DWORD        dwStartType,
	_In_        DWORD        dwErrorControl,
	_In_opt_    LPCSTR     lpBinaryPathName,
	_In_opt_    LPCSTR     lpLoadOrderGroup,
	_Out_opt_   LPDWORD      lpdwTagId,
	_In_opt_    LPCSTR     lpDependencies,
	_In_opt_    LPCSTR     lpServiceStartName,
	_In_opt_    LPCSTR     lpPassword
	);

typedef BOOL(WINAPI* PFN_CloseServiceHandle)
(
	_In_        SC_HANDLE   hSCObject
	);

//KERNEL32.CopyFileA - 48 89 5C 24 08        - mov [rsp+08],rbx

typedef BOOL(WINAPI* PFN_CopyFileA)(
	_In_ LPCSTR lpExistingFileName,
	_In_ LPCSTR lpNewFileName,
	_In_ BOOL bFailIfExists
	);


typedef BOOL(WINAPI* PFN_DeleteFileA)
(
	_In_ LPCSTR lpFileName
	);


typedef LONG(WINAPI* PFN_RegOpenKeyExA)
(
	_In_        HKEY    hKey,
	_In_opt_    LPCSTR  lpSubKey,
	_In_        DWORD   ulOptions,
	_In_        REGSAM  samDesired,
	_Out_       PHKEY   phkResult
	);

typedef LONG(WINAPI* PFN_RegSetValueExA)
(
	_In_        HKEY    hKey,
	_In_opt_    LPCSTR  lpValueName,
	_Reserved_  DWORD   Reserved,
	_In_        DWORD   dwType,
	_In_reads_bytes_opt_(cbData) CONST BYTE* lpData,
	_In_        DWORD   cbData
	);

typedef LONG(WINAPI* PFN_RegCloseKey)
(
	_In_        HKEY    hKey
	);


typedef	struct SellcodeEvn
{
	PFN_MessageBoxA m_pfnMessageBoxA;
	PFN_LoadLibraryA m_pfnLoadLibraryA;
	PFN_GetProcAddress m_pfnGetProcAddress;

	PFN_VirtualAlloc m_pfnVirtualAlloc;
	PFN_VirtualFree m_pfnVirtualFree;

	PFN_CreateFileA m_pfnCreateFileA;
	PFN_GetFileSize m_pfnGetFileSize;
	PFN_ReadFile m_pfnReadFile;

	PFN_CreateMutexA m_pfnCreateMutexA;
	PFN_GetLastError m_pfnGetLastError;


	// 新增函数指针
	PFN_GetEnvironmentVariableA m_pfnGetEnvironmentVariableA;
	PFN_CreateProcessA m_pfnCreateProcessA;
	PFN_VirtualAllocEx m_pfnVirtualAllocEx;
	PFN_VirtualFreeEx m_pfnVirtualFreeEx;
	PFN_CreateRemoteThread m_pfnCreateRemoteThread;
	PFN_WriteProcessMemory m_pfnWriteProcessMemory;
	PFN_ResumeThread m_pfnResumeThread;
	PFN_CloseHandle m_pfnCloseHandle;

	// 新增函数指针-进程枚举和Wow64重定向
	PFN_Wow64DisableWow64FsRedirection m_pfnWow64DisableWow64FsRedirection;
	PFN_Wow64RevertWow64FsRedirection m_pfnWow64RevertWow64FsRedirection;
	PFN_CreateToolhelp32Snapshot m_pfnCreateToolhelp32Snapshot;
	PFN_Process32First m_pfnProcess32First;
	PFN_Process32Next m_pfnProcess32Next;
	PFN_Sleep m_pfnSleep;

	PFN_OpenSCManagerA m_pfnOpenSCManagerA;
	PFN_CreateServiceA m_pfnCreateServiceA;
	PFN_CloseServiceHandle  m_pfnCloseServiceHandle;


	PFN_CopyFileA  m_pfnCopyFileA;
	PFN_DeleteFileA  m_pfnDeleteFileA;

	PFN_RegOpenKeyExA m_pfnRegOpenKeyExA;
	PFN_RegSetValueExA m_pfnRegSetValueExA;
	PFN_RegCloseKey m_pfnRegCloseKey;


}SCENV, * PSCENV;

// 自定义的函数声明
void InitEnv(PSCENV pEnv);


EXTERN_C ULONG numadd(ULONG a, ULONG b);
EXTERN_C HMODULE MyGetModuleKernel();
int MyStrCmp(char* pDst, char* pSrc);
FARPROC MyGetProcAddress(HMODULE hModule, char* lpProcName);
