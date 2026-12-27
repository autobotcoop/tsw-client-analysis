// flags: /GS
#include "p.h"
void (C_f3e800::* volatile k6)(const Params_f3e800*) = &C_f3e800::FUN_00f3e800;
void below(int* a, int b, int c, Name n, float* v);
// a stand-in: 0x8dc4a0
KEEP bool Values::FUN_008dc4a0(Name name, float* value)
{
    int* place = f24; int old = place[16]; int now = f20;
    place[16] = now;
    if (now) *(int*)(now + 0x24) = 1;
    below(place, f28, f2c, name, value); double d = old; below((int*)&d, f28, f2c, name, value);
    place[16] = old;
    return true;
}
template<int N> KEEP void more()
{
#ifndef FEW
    g_isink = FUN_00f37030((Dynel_f37030*)g_pointer) > 1.0f;
#endif
    g_sink = FUN_005415c0(g_isink + N);
    FUN_00402890((PtrTarget_c*)g_pointer);
    float v; Name n; n.text = (const char*)g_pointer; g_isink = ((Values*)g_pointer)->FUN_008dc4a0(n, &v); g_isink = (int)v;
    int key = g_isink; g_sink = ((std::map<int, Skill*>*)g_pointer)->find(key)->second;
}
void (* volatile k8[])() = { more<1>, more<2>, more<3>, more<4>, more<5>, more<6> };
