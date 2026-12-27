// flags: /GS /DSTDC /DR10 /DAL /DNEWAL
#include "s.h"
void far_away(void* a, double* d);
void* far_block(uint n);
void far_free(void* p);
KEEP void __cdecl FUN_004643f0(const char* t, const char* f, int l, int v)
{
#if defined(AL)
    { std::string s = FUN_009778c0(t, l, v); far_away(&s, 0); }
#elif defined(AS)
    { std::string s; far_away(&s, 0); std::string u(t); u += f; far_away(&u, 0); }
#endif
    double d = l; far_away((void*)t, &d); g_sink = f; g_isink = (int)d + v;
}
#define NEED(x) double d = x; far_away(0, &d); g_isink = (int)d;
KEEP void* FUN_00882d10(uint size, uint alignment, uint flags)
{
#ifdef NEWAL
    NEED(size)
#endif
    g_isink = alignment + flags; return far_block(size);
}
#if defined(R1)
KEEP void report(int code) { std::string s; far_away(&s, 0); g_isink = code; }
KEEP void operator delete(void* p) { if (p) { if (g_isink == 5) report(1); far_free(p); } }
#elif defined(R2)
KEEP void report(int code) { std::string s(g_text); s += g_text; far_away(&s, 0); FUN_004643f0(s.c_str(), g_text, code, 1); }
KEEP void operator delete(void* p) { if (p) { if (g_isink == 5) report(1); far_free(p); } }
#elif defined(R4)
KEEP void report(int code) { std::string s = FUN_009778c0(g_text, code, 7); far_away(&s, 0); NEED(3) g_isink = code; }
KEEP void operator delete(void* p) { if (p) { NEED(4) if (g_isink == 5) report(1); far_free(p); } }
#elif defined(R5)
KEEP void report(int code) { std::string s = FUN_009778c0(g_text, code, 7); FUN_004643f0(s.c_str(), g_text, code, 1); }
KEEP void operator delete(void* p) { if (p) { NEED(4) if (g_isink == 5) report(1); far_free(p); } }
#elif defined(R9)
KEEP void report(int code) { std::string s = FUN_009778c0(g_text, code, 7); far_away(&s, 0); g_isink = code; }
KEEP void deep(void* p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; if (g_isink == 5) report(1); far_free(p); }
KEEP void operator delete(void* p) { if (p) { if (g_isink == 4) deep(p); else far_free(p); } }
#elif defined(R10)
KEEP void deep(void* p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; FUN_004643f0(g_text, g_text, 3, 1); far_free(p); }
KEEP void operator delete(void* p) { if (p) { if (g_isink == 4) deep(p); else far_free(p); } }
#elif defined(R11)
KEEP void deep(void* p) { g_isink = 3; FUN_004643f0(g_text, g_text, 3, 1); far_free(p); }
KEEP void operator delete(void* p) { if (p) { if (g_isink == 4) deep(p); else far_free(p); } }
#elif defined(R12)
KEEP void operator delete(void* p) { if (p) { if (g_isink == 4) FUN_004643f0(g_text, g_text, 3, 1); far_free(p); } }
#elif defined(E1)
KEEP void operator delete(void* p) { if (p) { __declspec(align(8)) char b[16]; far_away(p, (double*)b); g_isink = b[0]; far_free(p); } }
#elif defined(E2)
KEEP void operator delete(void* p) { if (p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; far_free(p); } }
#elif defined(E3)
KEEP void operator delete(void* p) { double d = 2; for (int i = 0; i < g_isink; ++i) { far_away(p, &d); d *= 1.5; } g_isink = (int)d; far_free(p); }
#elif defined(E4)
KEEP void operator delete(void* p) { NEED(2) if (p) far_free(p); }
#elif defined(E5)
KEEP void inner(void* p) { NEED(2) far_free(p); }
void (* volatile taken_inner)(void*) = &inner;
KEEP void operator delete(void* p) { if (p) { inner(p); g_isink = 3; } }
#elif defined(E6)
KEEP void inner(void* p) { NEED(2) far_free(p); }
void (* volatile taken_inner)(void*) = &inner;
KEEP void operator delete(void* p) { if (p) { if (g_isink == 7) inner(p); else far_free(p); g_isink = 3; } }
#elif defined(DELAL)
KEEP void operator delete(void* p) { if (p) { NEED(2) far_free(p); } }
#else
KEEP void operator delete(void* p) { if (p) far_free(p); }
#endif
#ifndef PLAINNEW
void* operator new(size_t n) { return FUN_00882d10(n, 8, 0); }
#endif
// their addresses are taken, so they keep the plain calling convention
void (* volatile taken_delete)(void*) = &operator delete;
void* volatile taken[] = { (void*)&FUN_004643f0, (void*)&FUN_00882d10 };
#ifdef TT
void (std::string::* volatile taken_tidy)(bool, size_t) = &std::string::_Tidy;
#endif
#ifdef TD
struct Holder_s { std::string s; };
template<class T> void kill(void* p) { ((T*)p)->~T(); }
void (* volatile taken_kill)(void*) = &kill<std::string>;
#endif