// flags: /GS plain
#include "p.h"
volatile const void* g_sink; volatile int g_isink; void* volatile g_pointer;
void PtrTarget_c::s0() {} void PtrTarget_c::s1() {} void PtrTarget_c::s2() {} void PtrTarget_c::s3() {}
Name FUN_008da190(const char* text) { Name n; n.text = text; return n; }
int Kind::s0() { return 0; } int Kind::s1() { return 0; } int Kind::s2(int a, int b) { return a + b; }
void far_away(void* a, double* d) { g_sink = a; *d += 1.0; }
void* far_block(unsigned n) { return malloc(n); }
void below(int* a, int b, int c, Name n, float* v) { g_sink = a; g_isink = b + c; *v = 1.0f; g_sink = n.text; }
