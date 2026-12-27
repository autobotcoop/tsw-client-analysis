// flags: /GS x87 plain
// Values of the Flash library: what is let go, set and compared.
#include <string.h>
#include <math.h>
extern volatile int g_isink; extern volatile const void* g_sink;
struct Mem { virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual void s4(); virtual void s5(); virtual void s6(); virtual void s7(); virtual void s8(); virtual void s9(); virtual void s10(); virtual void s11(); virtual void put(void* p); };
extern Mem* g_mem; Mem* g_mem;
struct Node2 { char pad[0xc]; int count; void FUN_011cfab0(); __forceinline void drop() { if (--count == 0) FUN_011cfab0(); } };
struct Flags2 { char pad[0xac]; bool bad; }; struct Traits2 { char pad[0x3c]; Flags2* vm; };
struct Object3 { void* v; int f4; unsigned refs; int fc; Traits2* traits; void FUN_0113bb30(); void FUN_013d5300(void* r, int hint); };
__forceinline bool weak_bit(unsigned f) { return ((f >> 9) & 1) != 0; }
struct Value2 {
    unsigned flags; int* weak; union { struct { Object3* o; void* q; }; Node2* s; double n; };
    int kind() const { return flags & 0x1f; } bool is_weak() const { return ((flags >> 9) & 1) != 0; }
    __forceinline bool null() const { return kind() >= 12 && kind() <= 15 && o == 0; }
    __forceinline void release() { unsigned f = flags; if ((int)(f & 0x1f) > 9) { if (weak_bit(f)) release_weak(); else FUN_013a9a30(); } }
    __forceinline void release_weak() { int* w = weak; if (--*w == 0) g_mem->put(w); flags &= ~0x21f; weak = 0; o = 0; q = 0; }
    void let_go(); void let_go_weak(); void let_go_strong(); void set_object(Object3* p); void FUN_013a9a30(); void FUN_0139f1c0();
    bool primitive(Value2& r, int hint) const; void FUN_0131d590(double d); void FUN_013aa230(const Value2& v);
};
void Value2::let_go() { unsigned f = flags; if ((int)(f & 0x1f) > 9) { if (weak_bit(f)) FUN_0139f1c0(); else FUN_013a9a30(); } }
void Value2::let_go_weak() { release_weak(); }
__forceinline void drop_object(Object3* o) { if (o) o->FUN_0113bb30(); }
void Value2::let_go_strong()
{
    switch (kind()) {
    case 10: s->drop(); break;
    case 11: case 12: case 13: case 14: case 15: if ((unsigned)o & 1) o = (Object3*)((unsigned)o - 1); else drop_object(o); break;
    case 16: case 17: if ((unsigned)q & 1) q = (void*)((unsigned)q - 1); else drop_object((Object3*)q); break;
    }
}
struct Pair2 { Object3* o; void* q; };
void Value2::set_object(Object3* p) { release(); Pair2 v; v.o = p; flags = (flags & ~0x1f) | 12; *(Pair2*)&o = v; if (p) p->refs = (p->refs + 1) & 0x8fbfffff; }
bool __stdcall FUN_011eab80(double d); bool __stdcall FUN_011eab00(double d);
int __cdecl whole(double d)
{
    union { double v; unsigned __int64 u; } w; w.v = d;
    if ((w.u & 0x7ff0000000000000ui64) == 0x7ff0000000000000ui64 || FUN_011eab80(d) || FUN_011eab00(d)) return 0;
    double a = floor(d < 0 ? -d : d);
    if (a > 4294967295.0) a = fmod(a, 4294967296.0);
    if (a >= 2147483648.0) { int n = (int)(a - 2147483648.0); return d < 0 ? (int)(0x80000000 - n) : (int)(n - 0x80000000); }
    return (int)(d < 0 ? -a : a);
}
void (Value2::* volatile k_let[])() = { &Value2::let_go, &Value2::let_go_weak, &Value2::let_go_strong }; void (Value2::* volatile k_set)(Object3*) = &Value2::set_object;
int (__cdecl* volatile k_whole_d)(double) = whole;
