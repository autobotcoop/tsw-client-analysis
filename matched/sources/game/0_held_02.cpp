// flags: /GS-
// Destructors of large base classes, and the small classes above them.
#include "two.h"
#include <vector>
#include <map>
#include <set>
#include <intrin.h>
void far_away(void* a, double* d); void FUN_004643f0(const char* t, const char* f, int l, int v); extern const char* volatile g_text;
const long OWN = 0x3baa0c40;
struct Target { virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual bool s4(); virtual int s5(); int f4; volatile long count; bool __stdcall last(); };
KEEP bool __stdcall Target::last() { double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; } return d > 2; }
bool (__stdcall Target::* volatile k_target_last)() = &Target::last;
KEEP void FUN_00402890(Target* t)
{ if (t->count != OWN) { while (_InterlockedDecrement(&t->count) <= 0) if (t->last()) return; } else t->s2(); }
struct Counted { Target* p; Counted() : p(0) {} Counted(const Counted& o) : p(0) { set(o.p); } Counted& operator=(const Counted& o) { if (p != o.p) { drop(); set(o.p); } return *this; }
    __forceinline void set(Target* o) { if (o) { p = o; if (o->count != OWN) _InterlockedExchangeAdd(&o->count, 1); else o->s3(); } }
    __forceinline void drop() { if (p) { Target* old = p; p = 0; FUN_00402890(old); } } ~Counted() { drop(); } };
struct Control { long uses; volatile long lock; volatile int depth; volatile unsigned long owner; void* target; };
KEEP void __stdcall FUN_00417310(Control* c)
{ double d = c->uses; for (int i = 0; i < g_isink; ++i) { far_away(c, &d); d *= 2.5; } if (d > 7) FUN_004643f0(g_text, g_text, 5, 1); FUN_00883070(c); }
struct Weak { Control* control; Target* target; Weak() : control(0), target(0) {} ~Weak() { if (control) FUN_00417310(control); } };
struct Block { int a, b, c; int uses; };
KEEP void FUN_00521610(Block* b) { double d = b->a; for (int i = 0; i < g_isink; ++i) { far_away(b, &d); d *= 1.5; } g_isink = (int)d; }
extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId();
KEEP void FUN_0040d570(void* p) { FUN_00883070(p); }
KEEP Block* FUN_00425b10(Block* b)
{
    static unsigned long owner = GetCurrentThreadId();
    if (owner != GetCurrentThreadId()) FUN_004643f0("ddddddddddddddddddddddddddddddddddddddddddd", "cccccccccccc", 0x1f4, 1);
    FUN_00521610(b); FUN_0040d570(b); return b;
}
struct Dynel { void* item; Block* block; Dynel() : item(0), block(0) {} ~Dynel() { Block* b = block; if (b && --b->uses == 0) FUN_00425b10(b); } };
struct Watched { virtual ~Watched() { if (control) { control->target = 0; FUN_00417310(control); } } Control* control; int f8, fc; Watched() : control(0) {} };
struct Task : Watched { Weak weak; std::vector<Counted> kept; int f28, f2c, f30, f34; virtual ~Task() {} virtual void run() { g_isink = f28; } };
struct Large : Task { std::string name; int f54; Counted one, two; int f60, f64; std::map<std::string, Counted> first; std::map<std::string, int> second; virtual ~Large(); virtual void run() { g_isink = f54; } };
KEEP Large::~Large() {}
template<int N> struct LargeOver : Large { int more; virtual ~LargeOver() {} virtual void run() { g_isink = N; } };
struct Effect : Watched { Weak weak; int f18, f1c; Counted one; int f24; Dynel a, b, c, d; int pad[12]; std::vector<Counted> kept; virtual ~Effect(); virtual void run() { g_isink = f18; } };
KEEP Effect::~Effect() {}
template<int N> struct EffectOver : Effect { int more; virtual ~EffectOver() {} virtual void run() { g_isink = N; } };
struct Texts3 { virtual ~Texts3(); std::set<int> ids; int f14, f18; struct Two { std::string a, b; } two; std::string c; virtual void run() { g_isink = f14; } };
KEEP Texts3::~Texts3() {}
template<int N> struct Texts3Over : Texts3 { int more; virtual ~Texts3Over() {} virtual void run() { g_isink = N; } };
template<class T> KEEP void make_held() { T* t = new T; g_pointer = t; t->run(); if (g_isink == 7) delete t; }
void (* volatile k_make_held[])() = { make_held<LargeOver<1> >, make_held<LargeOver<2> >, make_held<EffectOver<1> >, make_held<EffectOver<2> >, make_held<Texts3Over<1> >, make_held<Texts3Over<2> > };
KEEP void use_held(int n)
{
    double need = n; for (int i = 0; i < g_isink; ++i) { far_away(&need, &need); need *= 1.5; }
    Large* l = (Large*)g_pointer; Texts3* t = (Texts3*)g_pointer; std::string key("k"); l->first[key]; l->second[key] = n; t->ids.insert(n); l->kept.push_back(l->one); l->first.erase(key); l->second.erase(key); t->ids.erase(n); g_isink = (int)need;
}
void (* volatile k_use_held)(int) = use_held;
