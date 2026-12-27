// flags: /GS
// Memory functions and the error handler in a loop of calls, as in the client.
#include "two.h"
void far_away(void* a, double* d); void far_free(void* p); void* far_block(unsigned n);
extern const char* volatile g_text;
KEEP void FUN_004643f0(const char* t, const char* f, int l, int v)
{
    { std::string s(t); far_away(&s, 0); }
    double d = l; far_away((void*)f, &d); g_isink = (int)d + v;
}
#ifndef NODEEP
// enters the loop of calls before the function that frees memory does
KEEP void deep(void* p)
{
    double d = 2;
    for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; }
    g_isink = (int)d; FUN_004643f0(g_text, g_text, 3, 1); far_free(p);
}
#endif
KEEP void FUN_00883070(void* p)
{
    if (p) {
        double d = 2;
        for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; }
        g_isink = (int)d;
        if (g_isink == 4) FUN_004643f0(g_text, g_text, 3, 1);
        far_free(p);
    }
}
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{
    double d = size;
    for (int i = 0; i < g_isink; ++i) { far_away(0, &d); d *= 1.5; }
    g_isink = (int)d + alignment + flags;
    if (g_isink == 4) FUN_004643f0(g_text, g_text, 4, 1);
    return far_block(size);
}
void* volatile taken[] = { (void*)&FUN_00882d10, (void*)&FUN_004643f0, (void*)&FUN_00883070 };
// ordinary functions of one file; the linker's optimizer decides where to inline them
KEEP void* operator new(size_t n) { return FUN_00882d10(n, 8, 0); }
KEEP void operator delete(void* p) { FUN_00883070(p); }
