// flags: /GS /DDIR
#include "p.h"
// 0xf3e800
void C_f3e800::FUN_00f3e800(const Params_f3e800* p)
{
    if (!field_0x4c)
        field_0x48 = FUN_00f37030(p->field_0x34);
    else
        field_0x48 = 0.0f;
}
// 0x402890
KEEP void FUN_00402890(PtrTarget_c* target)
{
    if (target->field_0x8 != OWN_COUNT) {
        while (_InterlockedDecrement(&target->field_0x8) <= 0)
            if (target->ReleasePtrRef()) return;
    } else
        target->s2();
}
std::vector<Table*>* DAT_024883e4;
void* operator new(size_t, void* p, int) { return p; }
inline std::vector<Table*>* Tables()
{
    if (!DAT_024883e4) {
        void* block = FUN_00882d10(0x10, 8, 0);
        DAT_024883e4 = block ? new (block, 0) std::vector<Table*>() : 0;
    }
    return DAT_024883e4;
}
// 0x5415c0
KEEP Table* FUN_005415c0(int id)
{
    std::vector<Table*>* tables = Tables();
    if (tables)
        for (std::vector<Table*>::iterator i = tables->begin(); i != tables->end(); ++i) {
            Table* table = *i;
            if (table && table->id == id) return table;
        }
    return 0;
}
__forceinline Ptr<State> GetState(Dynel_f37030* dynel, int key, int what)
{
    Table* table = FUN_005415c0(dynel->kind.s2(0x15, 0));
#if defined(S1)
    Skill* skill;
    return table && (skill = table->Find(key)) ? FUN_0054b0c0(dynel, skill, what) : Ptr<State>();
#elif defined(S2)
    if (table) {
        Skill* skill = table->Find(key);
        if (skill) return FUN_0054b0c0(dynel, skill, what);
    }
    return Ptr<State>();
#else
    Skill* skill = table ? table->Find(key) : 0;
    return skill ? FUN_0054b0c0(dynel, skill, what) : Ptr<State>();
#endif
}
__forceinline bool GetValue(Dynel_f37030* dynel, float* value)
{
#if defined(S3)
    Table* table = FUN_005415c0(dynel->kind.s2(0x15, 0));
    Skill* skill;
    Ptr<State> state = table && (skill = table->Find(0x23)) ? FUN_0054b0c0(dynel, skill, 0x197) : Ptr<State>();
#else
    Ptr<State> state = GetState(dynel, 0x23, 0x197);
#endif
#ifdef R2
    return state.p && dynel->FUN_005240f0().p && dynel->FUN_005240f0()->Get(state->field_0x98, value);
#else
    if (state.p && dynel->FUN_005240f0().p)
        if (dynel->FUN_005240f0()->Get(state->field_0x98, value)) return true;
    return false;
#endif
}
// 0xf37030
KEEP float FUN_00f37030(Dynel_f37030* dynel)
{
    float value = 0.0f;
#ifdef DIR
    Table* table = FUN_005415c0(dynel->kind.s2(0x15, 0));
    Skill* skill;
    Ptr<State> state = table && (skill = table->Find(0x23)) ? FUN_0054b0c0(dynel, skill, 0x197) : Ptr<State>();
#ifdef DIR2
    if (state.p && dynel->FUN_005240f0().p && dynel->FUN_005240f0()->Get(state->field_0x98, &value)) return value;
#else
    if (state.p && dynel->FUN_005240f0().p)
        if (dynel->FUN_005240f0()->Get(state->field_0x98, &value)) return value;
#endif
#else
    if (GetValue(dynel, &value)) return value;
#endif
    return 0.0f;
}