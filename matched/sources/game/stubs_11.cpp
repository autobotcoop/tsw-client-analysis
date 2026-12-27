// flags: /GS plain
#include <cstdlib>
volatile const void* g_sink; volatile int g_isink; void* volatile g_pointer;
void* far_block(unsigned n) { return malloc(n); }
struct Connection; struct Listener { virtual void listener_slot(); }; void Listener::listener_slot() { g_isink = 1; }
struct One { int a; }; struct Two { int b; }; struct Both : One, Two { void method(); }; void Both::method() { g_isink = 9; }
