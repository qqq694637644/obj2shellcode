//#pragma once
////#include <string>
//#include "lazy_importer.hpp"
//#include <Windows.h>
//#define SIZE_T unsigned long
//
//extern "C" {
//#pragma function(memcmp)
//    int __cdecl memcmp(const void* buf1, const void* buf2, size_t num) {
//        const unsigned char* p1 = static_cast<const unsigned char*>(buf1);
//        const unsigned char* p2 = static_cast<const unsigned char*>(buf2);
//        for (size_t i = 0; i < num; ++i) {
//            if (p1[i] != p2[i]) {
//                return p1[i] < p2[i] ? -1 : 1;
//            }
//        }
//        return 0;
//    }
////#pragma function(memmove)
////    void* __cdecl memmove(void* dest, const void* src, size_t num) {
////        __movsb(static_cast<unsigned char*>(dest), static_cast<const unsigned char*>(src), num);
////        return dest;
////    }
////#pragma function(memset)
////    void* __cdecl memset(void* dest, int value, size_t num) {
////        __stosb(static_cast<unsigned char*>(dest), static_cast<unsigned char>(value), num);
////        return dest;
////    }
////#pragma function(mymemcpy)
//}
//void* __cdecl mymalloc(size_t size) {
//    return LI_FN(VirtualAlloc)(nullptr, size, MEM_COMMIT, PAGE_READWRITE);
//}
//
//void __cdecl myfree(void* memblock) {
//    LI_FN(VirtualFree)(memblock, 0, MEM_RELEASE);
//}
//void* __cdecl mymemcpy(void* dest, const void* src, size_t num) {
//    __movsb(static_cast<unsigned char*>(dest), static_cast<const unsigned char*>(src), num);
//    return dest;
//}
//SIZE_T __cdecl mystrlen(const char* str) {
//    const char* eos = str;
//    while (*eos++);
//    return (eos - str - 1);
//}
//class  string {
//public:
//    string();
//    string(char* s);
//    ~string();
//
//    char* c_str() const;
//    SIZE_T size() const;
//    volatile string& operator=(char* s) volatile;
//    bool operator==(char* s) const volatile;
//private:
//    char* data;
//    SIZE_T len;
//
//    void* operator new(size_t size);
//    void operator delete(void* p);
//};
//
//bool string::operator==(char* s) const volatile {
//    if (s == nullptr) {
//        return false;
//    }
//    size_t slen = strlen(s);
//    if (len != slen) {
//        return false;
//    }
//    return memcmp(data, s, len) == 0;
//}
//
//string::string() : data(nullptr), len(0) {}
//
//string::string(char* s) {
//    if (s == nullptr) {
//        data = nullptr;
//        len = 0;
//    }
//    else {
//        len = mystrlen(s);
//        data = static_cast<char*>(mymalloc(len + 1));
//        mymemcpy(data, s, len + 1);
//    }
//}
//
//volatile string& string::operator=(char* s) volatile {
//    if (data != nullptr) {
//        myfree(data);
//        data = nullptr;
//        len = 0;
//    }
//
//    if (s == nullptr) {
//        return *this;
//    }
//
//    len = strlen(s);
//    data = static_cast<char*>(mymalloc(len + 1));
//    mymemcpy(data, s, len + 1);
//
//    return *this;
//}
//
//void* string::operator new(size_t size) {
//    return mymalloc(size);
//}
//
//void string::operator delete(void* p) {
//    myfree(p);
//}
//string::~string() {
//    if (data != nullptr) {
//        //delete[] data;
//        myfree(data);
//        data = nullptr;
//        len = 0;
//    }
//}
//
//char* string::c_str() const {
//    return data;
//}
//
//SIZE_T string::size() const {
//    return len;
//}