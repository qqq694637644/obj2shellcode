#include "../shellcode.h"

int export_HashEncode(const char* data) {
	DWORD hash = 0x35;
	while (*data) {
		hash += *data++ + (hash << 1);  // 遍历字符数组直到遇到 '\0'
	}
	return hash;
}

SC_EXPORT LPVOID WINAPI export_FindHash(HANDLE hand, int hash) {
	PIMAGE_DOS_HEADER Dos_Header = (PIMAGE_DOS_HEADER)hand;
	PIMAGE_NT_HEADERS Nt_Headers = (PIMAGE_NT_HEADERS)((LPBYTE)hand + Dos_Header->e_lfanew);
	PIMAGE_EXPORT_DIRECTORY Export_Directory = (PIMAGE_EXPORT_DIRECTORY)((LPBYTE)hand + Nt_Headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

	DWORD* fAddr = (DWORD*)((LPBYTE)hand + Export_Directory->AddressOfFunctions);
	DWORD* fNames = (DWORD*)((LPBYTE)hand + Export_Directory->AddressOfNames);
	WORD* ordinal = (WORD*)((LPBYTE)hand + Export_Directory->AddressOfNameOrdinals);

	for (DWORD i = 0; i < Export_Directory->NumberOfFunctions; i++) {
		if (export_HashEncode((LPSTR)((LPBYTE)hand + fNames[i])) == hash) {
			return (LPVOID)((LPBYTE)hand + fAddr[ordinal[i]]);
		}
	}
	return nullptr;
}