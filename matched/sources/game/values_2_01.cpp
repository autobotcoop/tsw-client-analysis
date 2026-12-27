// flags: /GS plain
#include <string.h>
extern volatile int g_isink; extern void* volatile g_pointer; extern const double g_zero; extern const double g_minus_zero;
double zero_number() { return g_zero; }
bool __stdcall is_zero(double d) { return memcmp(&d, &g_zero, sizeof(d)) == 0; }
bool __stdcall is_minus_zero(double d) { return memcmp(&d, &g_minus_zero, sizeof(d)) == 0; }
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Value { int flags, extra; double n; Check FUN_013acdc0(double& out, int kind) const; };
Check Value::FUN_013acdc0(double& out, int kind) const { out = kind + g_isink; g_pointer = (void*)this; return false; }
