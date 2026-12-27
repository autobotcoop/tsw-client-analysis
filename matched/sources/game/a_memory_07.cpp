// flags: /GS
// Memory functions, the error handler and the formatted string in a loop of calls, as in the client.
#include "two.h"
#include <stdarg.h>
#include <stdio.h>
void far_away(void* a, double* d); void far_free(void* p); void* far_block(unsigned n);
extern const char* volatile g_text; std::string FUN_009778c0(const char* format, ...);
void vector_users(int n);
KEEP void FUN_004643f0(const char* t, const char* f, int l, int v)
{
 vector_users(g_isink); { std::string s = FUN_009778c0(t, l, v); far_away(&s, 0); }
    double d = l; far_away((void*)t, &d); g_pointer = (void*)f; g_isink = (int)d + v;
}
KEEP void more_text() { double d = 3; for (int i = 0; i < g_isink; ++i) { far_away(g_pointer, &d); d *= 1.5; } g_isink = (int)d + 9; { std::string a(g_text); far_away(&a, 0); } }
KEEP void deep_new(void* p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; FUN_004643f0(g_text, g_text, 4, 1); }
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{ g_isink = alignment + flags; if (g_isink == 4) deep_new(0); return far_block(size); }
KEEP void deep(void* p) { more_text(); double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; FUN_004643f0(g_text, g_text, 4, 1); far_free(p); }
KEEP void FUN_00883070(void* p) { if (p) { if (g_isink == 4) deep(p); else far_free(p); } }
void* volatile taken[] = { (void*)&FUN_00882d10, (void*)&FUN_004643f0, (void*)&FUN_00883070 };
KEEP void* operator new(size_t n) { return FUN_00882d10(n, 8, 0); }
KEEP void operator delete(void* p) { FUN_00883070(p); }
// 0x9776c0
KEEP std::string& __stdcall FUN_009776c0(std::string& out, const char* pzFormat, va_list arguments)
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
template<int N> KEEP void strings() { std::string a, b(g_text); a = b; a += g_text; g_isink = a.size() + b.size() + N; }
#define T1(n) strings<n>, strings<n+1>, strings<n+2>, strings<n+3>, strings<n+4>, strings<n+5>, strings<n+6>, strings<n+7>, strings<n+8>, strings<n+9>,
#define H1(n) T1(n) T1(n+10) T1(n+20) T1(n+30) T1(n+40) T1(n+50) T1(n+60) T1(n+70) T1(n+80) T1(n+90)
void (* volatile k_strings[])() = { H1(0) H1(100) H1(200) H1(300) H1(400) 0 };
