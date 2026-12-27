// flags: /GS plain
#include "s.h"
volatile const void* g_sink; volatile int g_isink; const char* volatile g_text; void* volatile g_pointer;
void Source_8aa1c0::slot0() {} void Source_8aa1c0::slot1(uint i) { g_isink = i; }
void far_away(void* a, double* d) { g_sink = a; *d += 1.0; }
void* far_block(uint n) { return malloc(n); }
void far_free(void* p) { free(p); }
void fill(std::string& s) { g_sink = &s; }
