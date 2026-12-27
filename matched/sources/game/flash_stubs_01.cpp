// flags: /GS plain
#include "flash.h"
#include <stdlib.h>
extern volatile const void* g_sink; extern volatile int g_isink;
void Node::FUN_011cfab0() { free(this); } void Thing3::FUN_0113bab0() { g_sink = this; g_isink = 3; }
Check Value::FUN_013b0b90(double& out) const { out = flags; g_isink = 1; return true; } Check Value::FUN_013d5770(Value& out, int hint) const { out.flags = hint; g_isink = 2; return hint != 0; }
void Value::FUN_01139410() { g_isink = flags; } void Value::FUN_013aa030(Thing3* o) { p = o; g_isink = 4; } void Value::FUN_0139f1c0() { g_isink = 5; g_sink = this; } void Value::FUN_013a9a30() { g_isink = 6; g_sink = this; }
int __cdecl FUN_0139cf50(double d) { g_isink = 7; return (int)d; }
struct Vm; struct Err { int id; Str text; Err* FUN_013a6880(int n, Vm* vm); }; struct Vm { char pad[0xc]; char* f0c; void FUN_013c1360(const Err* e); }; struct Part { Str FUN_013e09a0(char* m); };
Err* Err::FUN_013a6880(int n, Vm* vm) { id = n; g_sink = vm; return this; } void Vm::FUN_013c1360(const Err* e) { g_sink = e; g_isink = 8; } Str Part::FUN_013e09a0(char* m) { Str s; s.p = (Node*)m; ++s.p->count; return s; }
struct Pool2 { void FUN_01458bc0(void* p); }; void Pool2::FUN_01458bc0(void* p) { free(p); g_isink = 9; }
