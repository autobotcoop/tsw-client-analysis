// flags: /GS plain
#include <cstdlib>
#include <string>
volatile const void* g_sink; volatile int g_isink; void* volatile g_pointer; const char* volatile g_text = "x";
void* far_block(unsigned n) { return malloc(n); }
void far_free(void* p) { free(p); }
void far_away(void* a, double* d) { g_sink = a; if (d) *d += 1.0; }
int make_number() { return g_isink; }
struct Listener { virtual void listener_slot(); }; void Listener::listener_slot() { g_isink = 1; }
struct Outside { virtual ~Outside(); int a; }; Outside::~Outside() { g_isink = a; }
struct One { int a; }; struct Two { int b; };
struct Both : One, Two { void m0(void* r); void m1(void* r, unsigned c, void* v); };
void Both::m0(void* r) { g_sink = r; } void Both::m1(void* r, unsigned c, void* v) { g_sink = r; g_sink = v; g_isink = c; }
void plain_strings() { std::string s(g_text); g_pointer = new std::string(s); g_isink = s.size(); }
void (* volatile k_plain)() = plain_strings;
