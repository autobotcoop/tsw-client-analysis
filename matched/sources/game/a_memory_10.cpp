// flags: /GS /DM1 /DD1
// Memory functions and the error handler in a loop of calls, as in the client.
#include "two.h"
void far_away(void* a, double* d); void far_free(void* p); void* far_block(unsigned n);
extern const char* volatile g_text;
KEEP void FUN_004643f0(const char* t, const char* f, int l, int v)
{
    { std::string s(t); far_away(&s, 0); }
    double d = l; far_away((void*)f, &d); g_isink = (int)d + v;
}
KEEP void deep(void* p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; FUN_004643f0(g_text, g_text, 3, 1); far_free(p); }
#ifdef D1
KEEP void operator delete(void* p) { if (p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; if (g_isink == 4) FUN_004643f0(g_text, g_text, 3, 1); far_free(p); } }
#else
KEEP void operator delete(void* p) { if (p) { if (g_isink == 4) deep(p); else far_free(p); } }
#endif
#if defined(M1)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags) { double d = size; for (int i = 0; i < g_isink; ++i) { far_away(0, &d); d *= 1.5; } g_isink = (int)d + alignment + flags; if (g_isink == 4) FUN_004643f0(g_text, g_text, 4, 1); return far_block(size); }
#elif defined(M2)
KEEP void* deep_new(unsigned size) { double d = size; for (int i = 0; i < g_isink; ++i) { far_away(0, &d); d *= 1.5; } g_isink = (int)d; FUN_004643f0(g_text, g_text, 4, 1); return far_block(size); }
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags) { g_isink = alignment + flags; if (g_isink == 4) return deep_new(size); return far_block(size); }
#elif defined(M3)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags) { double d = size; far_away(0, &d); g_isink = (int)d + alignment + flags; if (g_isink == 4) FUN_004643f0(g_text, g_text, 4, 1); return far_block(size); }
#else
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags) { double d = size; for (int i = 0; i < g_isink; ++i) { far_away(0, &d); d *= 1.5; } g_isink = (int)d + alignment + flags; return far_block(size); }
#endif
void* volatile taken[] = { (void*)&FUN_00882d10, (void*)&FUN_004643f0 };
void (* volatile taken_delete)(void*) = &operator delete;
