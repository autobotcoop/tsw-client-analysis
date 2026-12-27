// flags: /GS /DSTDC /DR10 /DAL
#include "s.h"
// 0x6d1d90
std::string C_6d1d90::FUN_006d1d90()
{
    return FUN_009778c0("hhhhhhhhhhhhhhhhhhh");
}
// 0x8aa1c0
void C_8aa1c0::FUN_008aa1c0(uint index)
{
#ifdef SZ
    if (index <= holder->size() - 1)
        holder->field_0x24->slot1(index);
#else
    Source_8aa1c0* source = holder->field_0x24;
    if (index <= source->field_0x4.size() + source->field_0x18 - 1)
        source->slot1(index);
#endif
    else
        holder->FUN_008a9b70(index)->source->slot1(index);
}
#ifdef STDC
#define CONV __stdcall
#else
#define CONV
#endif
// 0x9776c0
KEEP std::string& CONV FUN_009776c0(std::string& out, const char* pzFormat, va_list arguments)
{
#line 494 "gg\\gggggggggg"
    if (!(pzFormat != 0)) FUN_004643f0("fffffffffffffffff", __FILE__, __LINE__, 1);
    int size = 0x1000;
    char buffer[0x1000];
    int count = _vsnprintf(buffer, size, pzFormat, arguments);
    if (count >= 0 && count < size) {
        out = buffer;
        return out;
    }
    do {
        size *= 2;
        char* block = (char*)FUN_00882d10(size, 8, 0);
        count = _vsnprintf(block, size, pzFormat, arguments);
        if (count >= 0 && count < size)
            out = block;
        FUN_00883070(block);
    } while (size <= 0x1000);
    return out;
}
// 0x9778c0
KEEP std::string FUN_009778c0(const char* pzFormat, ...)
{
    bool ok = pzFormat != 0;
#line 603 "gg\\gggggggggg"
    if (!ok) FUN_004643f0("fffffffffffffffff", __FILE__, __LINE__, 1);
    std::string out;
    va_list arguments;
    va_start(arguments, pzFormat);
    FUN_009776c0(out, pzFormat, arguments);
    return out;
}
// 0x8a9b70
KEEP Found_8aa1c0* Holder_8aa1c0::FUN_008a9b70(uint index)
{
#line 185 "llllllllllllllllllllllllllll"
    if (!(index > size() - 1)) FUN_004643f0("jjjjjjjjjjjjjjjjjjjjjjjjjjj", __FILE__, 185, 1);
    if (!(index <= field_0x38)) FUN_004643f0("iiiiiiiiiiiiiiiiiiiiiiii", __FILE__, 186, 1);
    uint found = field_0x4[index - field_0x24->field_0x4.size() - field_0x24->field_0x18];
    if (!(found < field_0x14.size())) FUN_004643f0("kkkkkkkkkkkkkkkkkkkkkkkkkkkkk", __FILE__, 188, 1);
    return &field_0x14[found];
}
