#include "shellcode.h"


typedef BOOL (*myTerminateProcess)(
	_In_ HANDLE hProcess,
	_In_ UINT uExitCode
);
SC_EXPORT_DATA(myTerminateProcess,funmyTerminateProcess)
SC_EXPORT void endprocess() {
	funmyTerminateProcess(HANDLE(-1), 0);
}