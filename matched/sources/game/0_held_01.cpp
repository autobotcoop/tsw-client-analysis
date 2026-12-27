// flags: /GS
// Destructors of large base classes, and the small classes above them.
#include "two.h"
#include <vector>
#include <map>
#include <set>
#include <intrin.h>
void far_away(void* a, double* d); void FUN_004643f0(const char* t, const char* f, int l, int v); extern const char* volatile g_text;
void FUN_004643f0(const char* t, const char* f, int l, int v);
namespace signals {
extern "C" __declspec(dllimport) void* __stdcall TlsGetValue(unsigned long);
unsigned long g_guard_index;
struct SlotBase; struct SignalBase;
struct SignalTarget { virtual ~SignalTarget(); SlotBase* first; int pad8, padc; };
struct EmitGuard { SlotBase* next; int state; EmitGuard* outer; };
struct SignalBase { SlotBase* head; void DisconnectInternal(SlotBase* slot, bool destroy); void Clear(); };
struct SlotBase {
    virtual ~SlotBase();
    virtual SlotBase* Clone(SignalBase* s) = 0;
    SignalBase* signal; SignalTarget* target; int count; SlotBase *previous, *next, *up, *down;
    __forceinline SlotBase(SignalTarget* l, SignalBase* s, int n)
        : signal(s), target(l), count(n), previous(0), next(0), up(0), down(0)
    {
        if (l) {
            if (l->first) l->first->up = this;
            down = l->first;
            up = 0;
            l->first = this;
            target = l;
        }
    }
};
KEEP void SignalBase::DisconnectInternal(SlotBase* slot, bool destroy)
{
    if (slot == 0) return;
    if (slot->signal != this) FUN_004643f0("aaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", 0x110, 1);
    for (EmitGuard* g = (EmitGuard*)TlsGetValue(g_guard_index); g; g = g->outer)
        if (g->next == slot) g->next = slot->next;
    if (slot->previous) slot->previous->next = slot->next; else head = slot->next;
    if (slot->next) slot->next->previous = slot->previous;
    slot->signal = 0;
    if (destroy) delete slot;
}
SlotBase::~SlotBase()
{
    if (signal) signal->DisconnectInternal(this, false);
    if (target) {
        if (up) up->down = down; else target->first = down;
        if (down) down->up = up;
        target = 0;
    }
}
SignalTarget::~SignalTarget() { while (first) delete first; }
KEEP void SignalBase::Clear() { while (head) DisconnectInternal(head, true); }
void (SignalBase::* volatile k_clear)() = &SignalBase::Clear;

struct A1 : SignalTarget { int x; virtual ~A1() {} }; struct A2 : SignalTarget { int x; virtual ~A2() {} }; KEEP void make_a() { g_pointer = new A1; g_pointer = new A2; } void (* volatile k_make_a)() = make_a;
}
const long OWN = 0x3baa0c40;
struct Target { virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual bool s4(); virtual int s5(); int f4; volatile long count; bool __stdcall last(); };
KEEP bool __stdcall Target::last() { double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; } return d > 2; }
bool (__stdcall Target::* volatile k_target_last)() = &Target::last;
KEEP void FUN_00402890(Target* t)
{ if (t->count != OWN) { while (_InterlockedDecrement(&t->count) <= 0) if (t->last()) return; } else t->s2(); }
template<class T> struct Ptr {
    T* p;
    Ptr() : p(0) {}
    Ptr(const Ptr& o) { start(o.p); }
    __forceinline void start(T* o) { p = 0; set(o); }
    ~Ptr() { if (p) { T* old = p; p = 0; FUN_00402890(old); } }
    __forceinline void set(T* o)
    {
        if (o) {
            p = o;
            if (o->count != OWN) _InterlockedExchangeAdd(&o->count, 1);
            else o->s3();
        }
    }
};
typedef Ptr<Target> Counted;
struct Control { long uses; volatile long lock; volatile int depth; volatile unsigned long owner; void* target; };
KEEP void __stdcall FUN_00417310(Control* c)
{ double d = c->uses; for (int i = 0; i < g_isink; ++i) { far_away(c, &d); d *= 2.5; } if (d > 7) FUN_004643f0(g_text, g_text, 5, 1); FUN_00883070(c); }
void* volatile k_keep_417310 = (void*)&FUN_00417310;
struct Weak { Control* control; Target* target; Weak() : control(0), target(0) {} ~Weak() { if (control) FUN_00417310(control); } };
struct Block { int a, b, c; int uses; };
KEEP void FUN_00521610(Block* b) { g_isink = b->a + b->b; g_pointer = b; }
extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId();
KEEP void FUN_0040d570(void* p) { FUN_00883070(p); }
void* volatile k_keep_40d570 = (void*)&FUN_0040d570;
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
template<int N> struct LargeOver : Large { int more; virtual ~LargeOver() {} virtual void run() { g_isink = N; } };
struct Effect : Watched { Weak weak; int f18, f1c; Counted one; int f24; Dynel a, b, c, d; int pad[12]; std::vector<Counted> kept; virtual ~Effect(); virtual void run() { g_isink = f18; } };
KEEP Effect::~Effect() {}
template<int N> struct EffectOver : Effect { int more; virtual ~EffectOver() {} virtual void run() { g_isink = N; } };
enum Kind3 { kind_none }; struct Texts3 { virtual ~Texts3(); std::set<Kind3> ids; int f14, f18; struct Open { union { char text[16]; char* place; }; unsigned size, room; int f18; Open() : size(0), room(15) { text[0] = 0; } __forceinline ~Open() { if (room >= 16) operator delete(place); room = 15; size = 0; text[0] = 0; } }; struct Two { Open a, b; } two; std::string c; virtual void run() { g_isink = f14; } };
KEEP Texts3::~Texts3() {}
template<int N> struct Texts3Over : Texts3 { int more; virtual ~Texts3Over() {} virtual void run() { g_isink = N; } };
KEEP Large::~Large() {}
template<class T> KEEP void make_held() { T* t = new T; g_pointer = t; t->run(); if (g_isink == 7) delete t; }
void (* volatile k_make_held[])() = { make_held<LargeOver<1> >, make_held<LargeOver<2> >, make_held<EffectOver<1> >, make_held<EffectOver<2> >, make_held<Texts3Over<1> >, make_held<Texts3Over<2> > };
KEEP void use_held(int n)
{
    double need = n; for (int i = 0; i < g_isink; ++i) { far_away(&need, &need); need *= 1.5; }
    Large* l = (Large*)g_pointer; Texts3* t = (Texts3*)g_pointer; std::string key("k");   l->kept.push_back(l->one);   g_isink = (int)need;
}
void (* volatile k_use_held)(int) = use_held;
struct State; void FUN_01582ed0(State* s, int table, int ref);
struct Reference { State* state; int ref; Reference(State* s, int n) : state(s), ref(n) {} KEEP ~Reference() { if (state && ref != -2) FUN_01582ed0(state, -10000, ref); } };
struct HasReference { virtual ~HasReference() {} int a; Reference r; HasReference() : r((State*)g_pointer, g_isink) {} };
KEEP void use_reference() { Reference a((State*)g_pointer, 3); far_away(&a, 0); Reference b((State*)g_pointer, 4); far_away(&b, 0); g_pointer = new HasReference; }
void (* volatile k_use_reference)() = use_reference;
