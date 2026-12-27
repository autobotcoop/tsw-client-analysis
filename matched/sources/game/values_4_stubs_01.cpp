// flags: /GS x87 plain
extern volatile int g_isink; extern volatile const void* g_sink;
struct Node2 { char pad[0xc]; int count; void FUN_011cfab0(); }; struct Object3 { void* v; void FUN_0113bb30(); }; struct Value2 { unsigned flags; void FUN_013a9a30(); void FUN_0139f1c0(); };
void Node2::FUN_011cfab0() { g_sink = this; g_isink = 21; } void Object3::FUN_0113bb30() { g_sink = v; g_isink = 22; } void Value2::FUN_013a9a30() { g_isink = flags + 1; g_sink = this; } void Value2::FUN_0139f1c0() { g_isink = flags + 2; g_sink = this; }
bool __stdcall FUN_011eab80(double d) { return d > g_isink; } bool __stdcall FUN_011eab00(double d) { return d < g_isink; }
