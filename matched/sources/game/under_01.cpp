// flags: /GS
// Stand-ins the optimizer can see; those whose address is taken keep the plain convention.
#include "p.h"
void far_away(void* a, double* d);
void* far_block(unsigned n);
#define NEED(x) double d = x; far_away(0, &d); g_isink = (int)d;
KEEP bool __stdcall PtrTarget_c::ReleasePtrRef() { NEED(1) g_sink = this; return g_isink != 0; }
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags) { NEED(size) g_isink = alignment + flags; return far_block(size); }
KEEP Ptr<Info> Dynel_f37030::FUN_005240f0() { NEED(2) Ptr<Info> r; r.Set((Info*)g_pointer); return r; }
KEEP Ptr<State> __fastcall FUN_0054b0c0(Dynel_f37030* dynel, Skill* skill, int what)
{
    NEED(3) Ptr<State> r; g_sink = dynel; g_isink = what; r.Set((State*)skill); return r;
}
void* (* volatile t1)(unsigned, unsigned, unsigned) = &FUN_00882d10;
Ptr<Info> (Dynel_f37030::* volatile t2)() = &Dynel_f37030::FUN_005240f0;
Ptr<State> (__fastcall * volatile t3)(Dynel_f37030*, Skill*, int) = &FUN_0054b0c0;
bool (__stdcall PtrTarget_c::* volatile t4)() = &PtrTarget_c::ReleasePtrRef;