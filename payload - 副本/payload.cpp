// payload.cpp : 定义静态库的函数。
//
#include "shellcode.h"
#include "xorstr.hpp"
#include "lazy_importer.hpp"
#include "string.cpp"
//#include <array>
//#include <string>
//#include <vector>

//extern "C" {
//#pragma function(memmove)
//    void* __cdecl memmove(void* dest, const void* src, size_t num) {
//        __movsb(static_cast<unsigned char*>(dest), static_cast<const unsigned char*>(src), num);
//        return dest;
//    }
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

template <typename T>
class SimpleVector {
public:
    SimpleVector(size_t capacity = 16) : m_capacity(capacity), m_size(0) {
        m_data = static_cast<T*>(LI_FN(VirtualAlloc)(LPVOID(0), sizeof(T) * m_capacity, MEM_COMMIT, PAGE_READWRITE));
    }
    ~SimpleVector() {
        if (m_data) LI_FN(VirtualFree)(m_data, 0, MEM_RELEASE);
    }

    void push_back(const T& value) {
        if (m_size == m_capacity) {
            m_capacity *= 2;
            m_data = static_cast<T*>(LI_FN(VirtualAlloc)(m_data, sizeof(T) * m_capacity, MEM_COMMIT, PAGE_READWRITE));
        }
        m_data[m_size++] = value;
    }

    T& operator[](size_t index) {
        return m_data[index];
    }

    size_t size() const { return m_size; }

private:
    T* m_data;
    size_t m_capacity;
    size_t m_size;
};

#ifndef _WIN64

__declspec(naked) uint8_t* getEip()
{
    __asm
    {
        call NEXT
        NEXT :
        pop eax
        ret
    }
}

SC_EXPORT DWORD fix(LPVOID lpParameter)
{
    uint8_t* eax = getEip();

    do
    {
        if (eax[0] != 0xDE ||
            eax[1] != 0xC0 ||
            eax[2] != 0xAD ||
            eax[3] != 0xDE
            )
        {
            eax--;
            continue;
        }
        else
            break;

    } while (true);

    uint8_t* base = eax;
    eax = getEip();

    do {
        if (eax[0] != 0xDE ||
            eax[1] != 0xC0 ||
            eax[2] != 0xAD ||
            eax[3] != 0xDE
            )
        {
            eax++;
            continue;
        }
        else
            break;

    } while (true);

    uint8_t* dir_rel = eax;
    uint32_t count = *(uint32_t*)(dir_rel + 0x4);

    dir_rel += 0x8;

    if (count > 0)
    {
        for (uint32_t i = 0; i < count; i++)
        {
            uint32_t* place = (uint32_t*)((*(uint32_t*)dir_rel) + base + 0x4);
            *place = (uint32_t)(*place + base + 0x4);
            dir_rel += 0x4;
        }
    }

    return 0;
}


#endif // 

//extern void ShellcodeFunctionCallExternExample(void);
const char* globalStr = "helloworld";
const char* globalStr1 = "你好中国：》";
int globalVar = 0x414141;


SC_EXPORT_DATA(volatile unsigned int, CaptureWidth)
SC_EXPORT_DATA(volatile unsigned int, CaptureHeight)
#ifdef _WIN64
SC_EXPORT_DATA(volatile unsigned int, Eight000)
#else
SC_EXPORT_DATA(volatile unsigned int, Seven00)
#endif // _WIN64



void printStatic()
{
    static int sta = 0;
    LI_FN(printf)("static value: %d\n", sta++);
}

/* shallcode 入口示例 */
SC_EXPORT DWORD ShellcodeFunctionEntryPointExample(LPVOID lpParameter)
{

    // 调试输出
    DbgPrint("Thread lpParameter %d", lpParameter);

    // 使用 sprintf 、 字符串 、 以及编译器常量 
    /*
    32位 CHAR buf[512] = { 0 }会调用c库函数_memset, 64位使用rep指令
    所以32位不应这样初始化，需显示调用LI_FN(memset)或者使用宏SecureZeroMemory
    */
    CHAR buf[512];
    SecureZeroMemory(buf, sizeof(buf));
    LI_FN(sprintf)(buf, "Hello The thread parameter is 0x%p and The function name is %s", lpParameter, __FUNCTION__);

    //使用系统 API
    LI_FN(MessageBoxA)(HWND(0), buf,"Display from shellcode", MB_OK | MB_TOPMOST);

    LI_FN(printf)("globalVar: %d\n",globalVar);
    LI_FN(printf)("globalStr: %s\n",globalStr);
    LI_FN(printf)("globalStr: %s\n", globalStr1);

    // 跨.cpp调用函数 可以通过 extern，也可以通过在共同头文件中给出声明
    //ShellcodeFunctionCallExternExample();

    int count = 0;

    do {
        printStatic();
        count++;
    } while (count < 3);

    auto a = [](const char* str)
    {
        LI_FN(printf)("lambda str: %s\n", str);
    };

    a("lambda test");
    struct data
    {
        const char* test;
        ULONG a;
    };
    SimpleVector <data> mytest;
    data test123;
    test123.test = "thismytest";
    test123.a = 0x12345;
    mytest.push_back(test123);
    LI_FN(printf)("globalStr: %s\n", mytest[0].test);
    return 0;
}


//SC_EXPORT_DATA(volatile ULONG64, oldaddr);
//SC_EXPORT_DATA(volatile ULONG64, openwudi);

//
//template <typename T, std::size_t N, std::size_t... I>
//constexpr std::array<T, N> copy_n_impl(const T(&arr)[N], std::index_sequence<I...>) {
//    return { {arr[I]...} };
//}
//
//template <typename T, std::size_t N>
//constexpr std::array<T, N> copy_n(const T(&arr)[N]) {
//    return copy_n_impl(arr, std::make_index_sequence<N>{});
//}
//
//template <std::size_t N>
//struct StringLiteral {
//    constexpr StringLiteral(const char(&str)[N])
//        : value(copy_n(str)) {}
//
//    std::array<char, N> value;
//};
//
//template <std::size_t N>
//constexpr auto MakeStringLiteral(const char(&str)[N]) {
//    return StringLiteral<N>(str);
//}
//
//#define MAKE_LITERAL(str) (MakeStringLiteral(str).value)

//
//#define _QWORD ULONG64
//
//ULONG64 sub_1B0920(ULONG64 a1) {
//    ULONG64 temp = *(unsigned __int8*)(a1 + 0x30);
//    return temp;
//}
//ULONG64 __fastcall sub_1B0930(ULONG64 a1) {
//    ULONG64 temp = *(unsigned __int8*)(a1 + 0xD0);
//    if (temp != 1) {
//        if (openwudi == 0) {
//            *(unsigned __int8*)(a1 + 0xD0) = 1;
//        }
//    }
//    return temp;
//}
//
//SC_EXPORT ULONG64 testfunc(ULONG64 inputParam) {
//    //constexpr auto arr = MakeStringLiteral("Hello from Shellcode").value;
//    //std::string str(arr.data(), sizeof(arr));
//    //DbgPrint("Thread lpParameter %d", lpParameter);
//    
//    if (*(_QWORD*)(inputParam + 0x3988)) {
//        ULONG64 pointer1 = *(_QWORD*)(inputParam + 0x3988);
//        int     counter1 = 0;
//        ULONG64 pointer2 = *(_QWORD*)(pointer1 + 0x50);
//        if ((int)((*(_QWORD*)(pointer1 + 0x58) - pointer2) / 0x120) > 0) {
//            do {
//                ULONG64 tempPointer = pointer2 + 0x120i64 * counter1;
//                if ((unsigned __int8)sub_1B0920(tempPointer) && (unsigned __int8)sub_1B0930(tempPointer) != 1) {
//                }
//                pointer2 = *(_QWORD*)(pointer1 + 80);
//                ++counter1;
//            } while (counter1 < (int)((*(_QWORD*)(pointer1 + 0x58) - pointer2) / 0x120));
//        }
//    }
//    return oldaddr;
//}