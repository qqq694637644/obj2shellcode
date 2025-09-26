//#include "shellcode.h"
////#include "lazy_importer.hpp"
////#include "string.cpp"
//#define sigplayer 0x179D038
//#define dfx 0x434
//
//typedef ULONG64(__stdcall* GetTickCount64Func)();
//struct data
//{
//	ULONG64 server;
//	//string 怪物当前技能;
//	ULONG64 需要防御时间;
//	//string 上次怪物技能名称;
//	float 上次怪物技能距离;
//	ULONG 当前攻击类型;
//	ULONG64 oldaddr;
//};
//SC_EXPORT_DATA(volatile data*, 全局)
////可以使用全局变量 可以使用字符串 
//// 可以使用静态变量
//// 可以使用lamada表达式
//
//
////template<typename T>
////T ReadMem(ULONG64 address) {
////	T value;
////	return value = *(T*)address;
////}
////不拷贝直接返回指针
//template<typename T>
//T DirReadMem(ULONG64 address) {
//	return *(T*)address;
//}
//#define read64(_X_) DirReadMem<ULONG64>(_X_)
//#define read32(_X_) DirReadMem<ULONG>(_X_)
////extern "C" _declspec(dllexport) volatile ULONGLONG(__stdcall *)() get_tick_count64; 
//
//SC_EXPORT_DATA(volatile GetTickCount64Func, get_tick_count64)
//
// ULONG64 GameTimeTick() {
//	return get_tick_count64();
//}
//#define _DWORD DWORD
//typedef ULONG64 _QWORD;
//
//class Vector3
//{
//public:
//	float x, y, z;
//	float mysqrt(float x) {
//		if (x <= 0) return 0;
//		float result = x;
//		float xhalf = 0.5f * result;
//		int i = *(int*)&result;
//		i = 0x5f3759df - (i >> 1);
//		result = *(float*)&i;
//		result = result * (1.5f - xhalf * result * result);
//		return 1 / result;
//	}
//	Vector3(float xx, float yy, float zz) : x(xx), y(yy), z(zz) {}
//	float Distance(const Vector3& v) {
//		float dx = v.x - x;
//		float dy = v.y - y;
//		float dz = v.z - z;
//		return mysqrt(dx * dx + dy * dy + dz * dz);
//	}
//};
//
//
//struct 动作数组 {
//	Vector3 v1;
//	Vector3 v2;
//	Vector3 v3;
//	Vector3 v4;
//	Vector3 v5;
//	Vector3 v6;
//};
// void 处理动作数组(ULONG64 a1, ULONG64 怪物对象) {
//	if (a1 == 0) {
//		return;
//	}
//	if (怪物对象 == 0) {
//		return;
//	}
//	if (*(_QWORD*)(*(_QWORD*)a1 + 0x18i64) == 0) {
//		return;
//	}
//	ULONG64 obj = read64(全局->server + sigplayer);
//	if (obj == 0) {
//		return;
//	}
//	ULONG64 Skill_Shape_point = (*(__int64(__fastcall**)(__int64))(*(_QWORD*)a1 + 0x18i64))(a1);
//	char* ptr = (char*)read64(怪物对象 + 0x720);
//	if (ptr == 0) {
//		return;
//	}
//	Vector3 playerV = DirReadMem<Vector3>(obj + dfx);
//	float minDistance = 3000.0f;
//	Vector3 怪物V = DirReadMem<Vector3>(怪物对象 + dfx);
//	minDistance = playerV.Distance(怪物V);
//
//	//全局->怪物当前技能 = ptr;
//
//	if (!Skill_Shape_point) {
//		return;
//	}
//	if (a1 == 0) {
//		return;
//	}
//	动作数组* p = (动作数组*)Skill_Shape_point;
//
//	float d1 = playerV.Distance(p->v1);
//	float d2 = playerV.Distance(p->v2);
//	float d3 = playerV.Distance(p->v3);
//	float d4 = playerV.Distance(p->v4);
//	float d5 = playerV.Distance(p->v5);
//	float d6 = playerV.Distance(p->v1);
//
//	if (d2 < minDistance) minDistance = d2;
//	if (d3 < minDistance) minDistance = d3;
//	if (d4 < minDistance) minDistance = d4;
//	if (d5 < minDistance) minDistance = d5;
//	if (d6 < minDistance) minDistance = d6;
//
//	if (minDistance < 1600.0f)
//	{
//		//防御
//		全局->需要防御时间 = GameTimeTick();
//		//LI_FN(OutputDebugStringA)("testttt");
//	}
//	//if (全局->上次怪物技能名称 == ptr)
//	//{
//	//	if (minDistance > 全局->上次怪物技能距离) {
//	//		全局->上次怪物技能距离 = minDistance;
//	//	}
//	//}
//	//else {
//	//	全局->上次怪物技能名称 = ptr;
//	//	全局->上次怪物技能距离 = minDistance;
//	//}
//}
//
// __int64 __fastcall sub_1B3360(_QWORD* inputArray, int inputValue, ULONG64 怪物对象) {
//	__int64 result1;
//	__int64(__fastcall * functionPointer)(_QWORD);
//	__int64 calculatedValue;
//	__int64 tempValue1;
//	__int64 tempValue2;
//	result1 = inputValue;
//	functionPointer = (__int64(__fastcall*)(_QWORD))inputArray[4];
//	calculatedValue = 9 * result1;
//	tempValue1 = inputArray[3];
//	tempValue2 = inputArray[9] + 0x20 * calculatedValue;
//	//打印::printf_scan("碰撞类型:%X", *(_DWORD*)(tempValue2 + 0xF4));
//	全局->当前攻击类型 = *(_DWORD*)(tempValue2 + 0xF4);
//	//if (*(_DWORD*)(tempValue2 + 0xF4) == 1)
//	//{
//	//	处理动作数组(tempValue2, 怪物对象);
//		//sub_1AAB30(tempValue2);                 // 都是碰撞函数
//	//}
//	//else if (*(_DWORD*)(tempValue2 + 0xF4) == 2)
//	//{
//	//	处理动作数组(tempValue2, 怪物对象);                 // 魔法碰撞函数
//	//}
//	//else
//	//{
//	if (*(_DWORD*)(tempValue2 + 0xF4) == 3) {
//		(*(void(__fastcall**)(_QWORD, __int64))(*(_QWORD*)inputArray[3] + 0x998i64))(inputArray[3], tempValue2);
//	}
//	//物理碰撞函数
//	//可能触发异常
//		处理动作数组(tempValue2, 怪物对象);
//	//}
//	return 1;
//}
//
//__int64 __fastcall sub_1B2900(__int64 a1)
//{
//	return *(unsigned __int8*)(a1 + 0x30);
//}
//__int64 __fastcall sub_1B2910(__int64 a1)
//{
//	return *(unsigned __int8*)(a1 + 0xD0);
//}
//ULONG64 怪物处理流程(void* obj, ULONG64 怪物对象) {
//	//注意这里要判断栈
//	_QWORD* v2; // rsi
//	int v3; // edi
//	__int64 v4; // r8
//	__int64 v5; // rbx
//	__int64 a1 = (__int64)obj;
//	__int64 qword_1838B98 = *(__int64*)(全局->server + 0x1838B98);
//	if (*(float*)(qword_1838B98 + 0xC) > *(float*)(a1 + 0x3248))
//	{
//		if (*(_QWORD*)(a1 + 0x3250))
//		{
//			v2 = *(_QWORD**)(a1 + 0x3250);
//			v3 = 0;
//			v4 = v2[9];
//			//if ((int)((v2[10] - v4) / 0x120) > 0)
//			//{
//			do
//			{
//				v5 = v4 + 0x120i64 * v3;
//				if ((unsigned __int8)sub_1B2900(v5) && (unsigned __int8)sub_1B2910(v5) != 1)
//				{
//				sub_1B3360(v2, v3, 怪物对象);
//				}
//				v4 = v2[9];
//				++v3;
//			} while (v3 < (int)((v2[0xA] - v4) / 0x120));
//			//}
//		}
//	}
//	return 1;
//}
//__int64 sub_F5C90(__int64 a1)
//{
//	unsigned int v1; // edx
//	__int64 v2; // rcx
//	__int64* v3;
//	v1 = *(_DWORD*)(a1 + 0x3718);
//	if (v1 == -1)
//		return 0i64;
//	v2 = 4 * (v1 & 0x3FFF);
//	v3 = (__int64*)*(PULONG64)(全局->server + 0x1574ED0);//
//	if (((DWORD)(v3[v2 + 2])) != v1 >> 0xE)
//		return 0i64;
//	else
//		return v3[v2 + 1];
//}
//
//SC_EXPORT __int64 __fastcall monsterhook(void* obj)
//{
//	//这里传入的是怪物对象 a1
//	__int64 result; // rax
//	__int64 v3; // rax
//	auto a1 = obj;
//	result = sub_F5C90((long long)a1);
//	if (result)
//	{
//		v3 = sub_F5C90((long long)a1);
//
//		//if (*(_QWORD*)(*(_QWORD*)v3 + 0xBF8i64) == (全局->server + 0x2F2DB0)) {
//			怪物处理流程((void*)v3, (ULONG64)a1);
//		//}
//
//	}
//	ULONG64(*func_ptr)(void*) = reinterpret_cast<ULONG64(*)(void*)>(全局->oldaddr);
//	return func_ptr(obj);
//}
//
