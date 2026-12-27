#pragma once
#include <stdarg.h>
#include <string>
#include <vector>
typedef unsigned int uint;
#define KEEP __declspec(noinline)
void __cdecl FUN_004643f0(const char* text, const char* file, int line, int level);
struct Source_8aa1c0 {
    virtual void slot0(); virtual void slot1(uint index);
    std::vector<int*> field_0x4; int pad; int field_0x18;
};
struct Found_8aa1c0 { char pad[0x40]; Source_8aa1c0* source; char pad2[0x10]; };
struct Holder_8aa1c0 {
    int field_0x0; std::vector<unsigned short> field_0x4; std::vector<Found_8aa1c0> field_0x14;
    Source_8aa1c0* field_0x24; char pad3[0x10]; uint field_0x38;
    Found_8aa1c0* FUN_008a9b70(uint index);
    uint size() const { return field_0x24->field_0x4.size() + field_0x24->field_0x18; }
};
struct C_8aa1c0 { int vtable; Holder_8aa1c0* holder; void FUN_008aa1c0(uint index); };
std::string FUN_009778c0(const char* format, ...);
struct C_6d1d90 { std::string FUN_006d1d90(); };
void* FUN_00882d10(uint size, uint alignment, uint flags);
#define FUN_00883070 operator delete
extern volatile const void* g_sink;
extern volatile int g_isink;
extern const char* volatile g_text;
extern void* volatile g_pointer;
