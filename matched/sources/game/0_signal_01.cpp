// flags: /GS
// The signal classes: a slot is in the list of its signal and in the list of its target.
#include "two.h"
extern "C" __declspec(dllimport) void* __stdcall TlsGetValue(unsigned long);
void FUN_004643f0(const char* t, const char* f, int l, int v); unsigned long g_guard_index;
struct SlotBase; struct SignalBase;
struct SignalTarget { virtual ~SignalTarget(); SlotBase* first; int pad8, padc; };
struct EmitGuard { SlotBase* next; SignalBase* state; EmitGuard* outer; };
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
struct SignalOwner : SignalBase { __forceinline void drop(SlotBase* slot); ~SignalOwner(); };
__forceinline void SignalOwner::drop(SlotBase* slot)
{
    if (slot == 0) return;
    if (slot->signal != this) FUN_004643f0("aaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", 0x110, 1);
    for (EmitGuard* g = (EmitGuard*)TlsGetValue(g_guard_index); g; g = g->outer)
        if (g->next == slot) g->next = slot->next;
    if (slot->previous) slot->previous->next = slot->next; else head = slot->next;
    if (slot->next) slot->next->previous = slot->previous;
    slot->signal = 0;
    delete slot;
}
KEEP SignalOwner::~SignalOwner()
{
    for (EmitGuard* g = (EmitGuard*)TlsGetValue(g_guard_index); g; g = g->outer) if (g->state == this) g->state = 0;
    while (head) drop(head);
}
SignalOwner g_signal_1, g_signal_2; struct HasSignal { virtual ~HasSignal() {} SignalOwner a, b; }; KEEP void make_signals() { g_pointer = new HasSignal; g_pointer = &g_signal_1; g_pointer = &g_signal_2; }
void (* volatile k_make_signals)() = make_signals;

#include <intrin.h>
struct Target {
    virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual bool s4(); virtual int s5();
    int f4; volatile long count; bool __stdcall last();
};
const long OWN = 0x3baa0c40;
void far_away(void* a, double* d);
KEEP bool __stdcall Target::last()
{ double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; } return d > 2; }
bool (__stdcall Target::* volatile k_last)() = &Target::last;
KEEP void FUN_00402890(Target* t)
{
    if (t->count != OWN) {
        while (_InterlockedDecrement(&t->count) <= 0)
            if (t->last()) return;
    } else
        t->s2();
}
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
struct Block { int a, b, c; int uses; };
extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId();
KEEP void FUN_0040d570(void* p) { FUN_00883070(p); }
KEEP void FUN_00521610(Block* b) { g_isink = b->a + b->b; g_pointer = b; }
KEEP Block* FUN_00425b10(Block* b)
{
    static unsigned long owner = GetCurrentThreadId();
    if (owner != GetCurrentThreadId()) FUN_004643f0("ddddddddddddddddddddddddddddddddddddddddddd", "cccccccccccc", 0x1f4, 1);
    FUN_00521610(b); FUN_0040d570(b); return b;
}
struct Dynel { void* item; Block* block;
    Dynel(const Dynel& o) : item(o.item), block(o.block) { if (block) ++block->uses; }
    ~Dynel() { if (block && --block->uses == 0) FUN_00425b10(block); } };

template<int Offset> struct Before { virtual void before(); char pad[Offset - 4]; };
template<int Offset> void Before<Offset>::before() { g_isink = Offset; }
struct Plain4 { int item; }; struct Virtual { int item; };
struct Single : SignalTarget { int item; };
template<int Offset> struct Multi : Before<Offset>, SignalTarget { };
template<> struct Multi<0> : SignalTarget, Plain4 { };
template<> struct Multi<4> : Plain4, SignalTarget { };
struct Pad30 { int items[12]; }; template<int Offset> struct Far : Before<Offset>, SignalTarget, Pad30, virtual Virtual { };
template<> struct Far<0> : SignalTarget, virtual Virtual { };
struct Signal : SignalBase {
    template<class S, class T, class M> KEEP void connect(T* owner, M m)
    {
        Signal* s = this; SlotBase* c = new S(owner, s, m);
        if (s->head) s->head->previous = c;
        c->next = s->head; c->previous = 0; s->head = c;
    }
};
template<class S, class T, class M> KEEP void use(int n)
{
    ((Signal*)g_pointer + n)->connect<S, T, M>((T*)g_pointer, *(M*)g_pointer);
    ((Signal*)g_pointer)->connect<S, T, M>((T*)g_pointer, (M)0);
}

template<class T> struct MethodSignature0 {
    typedef bool (T::*Method)(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7);
    static bool Emit(SignalTarget* t, int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6, a7); }
};
template<class T> struct MethodSlot0 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature0<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot0(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 8), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot0(static_cast<T*>(target), s, method); }
    virtual bool Call(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, a7, method); }
};
struct FunctionSlot0 : SlotBase {
    typedef bool (*Function)(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7); Function function;
    KEEP FunctionSlot0(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 8), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot0(target, s, function); }
    virtual bool Call(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7) const { return function(a0, a1, a2, a3, a4, a5, a6, a7); }
};

template<class T> struct MethodSignature1 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, int a2);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot1 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature1<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot1(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot1(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot1 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, int a2); Function function;
    KEEP FunctionSlot1(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot1(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature2 {
    typedef void (T::*Method)();
    static void Emit(SignalTarget* t, Method m) { (static_cast<T*>(t)->*m)(); }
};
template<class T> struct MethodSlot2 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature2<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot2(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 0), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot2(static_cast<T*>(target), s, method); }
    virtual void Call() const { S::Emit(static_cast<T*>(target), method); }
};
struct FunctionSlot2 : SlotBase {
    typedef void (*Function)(); Function function;
    KEEP FunctionSlot2(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 0), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot2(target, s, function); }
    virtual void Call() const { function(); }
};

template<class T> struct MethodSignature3 {
    typedef void (T::*Method)(int a0, bool a1);
    static void Emit(SignalTarget* t, int a0, bool a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot3 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature3<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot3(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot3(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, bool a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot3 : SlotBase {
    typedef void (*Function)(int a0, bool a1); Function function;
    KEEP FunctionSlot3(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot3(target, s, function); }
    virtual void Call(int a0, bool a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature4 {
    typedef void (T::*Method)(int a0);
    static void Emit(SignalTarget* t, int a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot4 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature4<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot4(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot4(static_cast<T*>(target), s, method); }
    virtual void Call(int a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot4 : SlotBase {
    typedef void (*Function)(int a0); Function function;
    KEEP FunctionSlot4(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot4(target, s, function); }
    virtual void Call(int a0) const { function(a0); }
};

template<class T> struct MethodSignature5 {
    typedef void (T::*Method)(int a0, int a1, int a2, bool a3);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, bool a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot5 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature5<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot5(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot5(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, bool a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot5 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, bool a3); Function function;
    KEEP FunctionSlot5(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot5(target, s, function); }
    virtual void Call(int a0, int a1, int a2, bool a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature6 {
    typedef void (T::*Method)(int a0, int a1);
    static void Emit(SignalTarget* t, int a0, int a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot6 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature6<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot6(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot6(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot6 : SlotBase {
    typedef void (*Function)(int a0, int a1); Function function;
    KEEP FunctionSlot6(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot6(target, s, function); }
    virtual void Call(int a0, int a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature7 {
    typedef void (T::*Method)(int a0, bool a1, bool a2);
    static void Emit(SignalTarget* t, int a0, bool a1, bool a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot7 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature7<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot7(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot7(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, bool a1, bool a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot7 : SlotBase {
    typedef void (*Function)(int a0, bool a1, bool a2); Function function;
    KEEP FunctionSlot7(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot7(target, s, function); }
    virtual void Call(int a0, bool a1, bool a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature8 {
    typedef void (T::*Method)(int a0, int a1, int a2);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot8 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature8<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot8(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot8(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot8 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2); Function function;
    KEEP FunctionSlot8(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot8(target, s, function); }
    virtual void Call(int a0, int a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature9 {
    typedef void (T::*Method)(float a0, float a1, float a2, int a3);
    static void Emit(SignalTarget* t, float a0, float a1, float a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot9 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature9<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot9(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot9(static_cast<T*>(target), s, method); }
    virtual void Call(float a0, float a1, float a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot9 : SlotBase {
    typedef void (*Function)(float a0, float a1, float a2, int a3); Function function;
    KEEP FunctionSlot9(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot9(target, s, function); }
    virtual void Call(float a0, float a1, float a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature10 {
    typedef void (T::*Method)(Ptr<Target> a0);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot10 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature10<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot10(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot10(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot10 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0); Function function;
    KEEP FunctionSlot10(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot10(target, s, function); }
    virtual void Call(Ptr<Target> a0) const { function(a0); }
};

template<class T> struct MethodSignature11 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot11 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature11<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot11(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot11(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot11 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1); Function function;
    KEEP FunctionSlot11(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot11(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature12 {
    typedef void (T::*Method)(bool a0);
    static void Emit(SignalTarget* t, bool a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot12 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature12<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot12(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot12(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot12 : SlotBase {
    typedef void (*Function)(bool a0); Function function;
    KEEP FunctionSlot12(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot12(target, s, function); }
    virtual void Call(bool a0) const { function(a0); }
};

template<class T> struct MethodSignature13 {
    typedef void (T::*Method)(Dynel a0);
    KEEP static void Emit(SignalTarget* t, Dynel a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot13 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature13<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot13(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot13(static_cast<T*>(target), s, method); }
    virtual void Call(Dynel a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot13 : SlotBase {
    typedef void (*Function)(Dynel a0); Function function;
    KEEP FunctionSlot13(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot13(target, s, function); }
    virtual void Call(Dynel a0) const { function(a0); }
};

template<class T> struct MethodSignature14 {
    typedef bool (T::*Method)();
    static bool Emit(SignalTarget* t, Method m) { return (static_cast<T*>(t)->*m)(); }
};
template<class T> struct MethodSlot14 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature14<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot14(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 0), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot14(static_cast<T*>(target), s, method); }
    virtual bool Call() const { return S::Emit(static_cast<T*>(target), method); }
};
struct FunctionSlot14 : SlotBase {
    typedef bool (*Function)(); Function function;
    KEEP FunctionSlot14(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 0), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot14(target, s, function); }
    virtual bool Call() const { return function(); }
};

template<class T> struct MethodSignature15 {
    typedef void (T::*Method)(Ptr<Target> a0, bool a1);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, bool a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot15 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature15<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot15(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot15(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, bool a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot15 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, bool a1); Function function;
    KEEP FunctionSlot15(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot15(target, s, function); }
    virtual void Call(Ptr<Target> a0, bool a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature16 {
    typedef void (T::*Method)(int a0, float a1, float a2, float a3, float a4);
    static void Emit(SignalTarget* t, int a0, float a1, float a2, float a3, float a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot16 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature16<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot16(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot16(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, float a1, float a2, float a3, float a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot16 : SlotBase {
    typedef void (*Function)(int a0, float a1, float a2, float a3, float a4); Function function;
    KEEP FunctionSlot16(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot16(target, s, function); }
    virtual void Call(int a0, float a1, float a2, float a3, float a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature17 {
    typedef void (T::*Method)(int a0, int a1, Ptr<Target> a2);
    KEEP static void Emit(SignalTarget* t, int a0, int a1, Ptr<Target> a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot17 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature17<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot17(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot17(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, Ptr<Target> a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot17 : SlotBase {
    typedef void (*Function)(int a0, int a1, Ptr<Target> a2); Function function;
    KEEP FunctionSlot17(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot17(target, s, function); }
    virtual void Call(int a0, int a1, Ptr<Target> a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature18 {
    typedef void (T::*Method)(Ptr<Target> a0, Ptr<Target> a1, int a2);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot18 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature18<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot18(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot18(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot18 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, Ptr<Target> a1, int a2); Function function;
    KEEP FunctionSlot18(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot18(target, s, function); }
    virtual void Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature19 {
    typedef void (T::*Method)(Ptr<Target> a0, Ptr<Target> a1);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot19 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature19<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot19(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot19(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, Ptr<Target> a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot19 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot19(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot19(target, s, function); }
    virtual void Call(Ptr<Target> a0, Ptr<Target> a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature20 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, int a2, bool a3);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, bool a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot20 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature20<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot20(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot20(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, bool a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot20 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, int a2, bool a3); Function function;
    KEEP FunctionSlot20(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot20(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, bool a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature21 {
    typedef bool (T::*Method)(int a0);
    static bool Emit(SignalTarget* t, int a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot21 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature21<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot21(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot21(static_cast<T*>(target), s, method); }
    virtual bool Call(int a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot21 : SlotBase {
    typedef bool (*Function)(int a0); Function function;
    KEEP FunctionSlot21(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot21(target, s, function); }
    virtual bool Call(int a0) const { return function(a0); }
};

template<class T> struct MethodSignature22 {
    typedef void (T::*Method)(int a0, int a1, int a2, int a3, int a4);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, int a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot22 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature22<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot22(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot22(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, int a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot22 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, int a3, int a4); Function function;
    KEEP FunctionSlot22(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot22(target, s, function); }
    virtual void Call(int a0, int a1, int a2, int a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature23 {
    typedef void (T::*Method)(int a0, int a1, float a2);
    static void Emit(SignalTarget* t, int a0, int a1, float a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot23 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature23<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot23(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot23(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, float a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot23 : SlotBase {
    typedef void (*Function)(int a0, int a1, float a2); Function function;
    KEEP FunctionSlot23(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot23(target, s, function); }
    virtual void Call(int a0, int a1, float a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature24 {
    typedef int (T::*Method)(int a0, int a1);
    static int Emit(SignalTarget* t, int a0, int a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot24 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature24<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot24(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot24(static_cast<T*>(target), s, method); }
    virtual int Call(int a0, int a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot24 : SlotBase {
    typedef int (*Function)(int a0, int a1); Function function;
    KEEP FunctionSlot24(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot24(target, s, function); }
    virtual int Call(int a0, int a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature25 {
    typedef bool (T::*Method)(int a0, int a1);
    static bool Emit(SignalTarget* t, int a0, int a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot25 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature25<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot25(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot25(static_cast<T*>(target), s, method); }
    virtual bool Call(int a0, int a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot25 : SlotBase {
    typedef bool (*Function)(int a0, int a1); Function function;
    KEEP FunctionSlot25(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot25(target, s, function); }
    virtual bool Call(int a0, int a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature26 {
    typedef void (T::*Method)(bool a0, int a1, int a2, int a3);
    static void Emit(SignalTarget* t, bool a0, int a1, int a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot26 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature26<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot26(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot26(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, int a1, int a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot26 : SlotBase {
    typedef void (*Function)(bool a0, int a1, int a2, int a3); Function function;
    KEEP FunctionSlot26(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot26(target, s, function); }
    virtual void Call(bool a0, int a1, int a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature27 {
    typedef double (T::*Method)(int a0);
    static double Emit(SignalTarget* t, int a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot27 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature27<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot27(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot27(static_cast<T*>(target), s, method); }
    virtual double Call(int a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot27 : SlotBase {
    typedef double (*Function)(int a0); Function function;
    KEEP FunctionSlot27(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot27(target, s, function); }
    virtual double Call(int a0) const { return function(a0); }
};

template<class T> struct MethodSignature28 {
    typedef void (T::*Method)(int a0, int a1, int a2, int a3);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot28 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature28<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot28(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot28(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot28 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, int a3); Function function;
    KEEP FunctionSlot28(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot28(target, s, function); }
    virtual void Call(int a0, int a1, int a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature29 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot29 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature29<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot29(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot29(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot29 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3); Function function;
    KEEP FunctionSlot29(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot29(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature30 {
    typedef void (T::*Method)(int a0, double a1);
    static void Emit(SignalTarget* t, int a0, double a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot30 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature30<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot30(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot30(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, double a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot30 : SlotBase {
    typedef void (*Function)(int a0, double a1); Function function;
    KEEP FunctionSlot30(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot30(target, s, function); }
    virtual void Call(int a0, double a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature31 {
    typedef void (T::*Method)(int a0, Ptr<Target> a1, Ptr<Target> a2, double a3, int a4);
    KEEP static void Emit(SignalTarget* t, int a0, Ptr<Target> a1, Ptr<Target> a2, double a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot31 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature31<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot31(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot31(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, Ptr<Target> a1, Ptr<Target> a2, double a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot31 : SlotBase {
    typedef void (*Function)(int a0, Ptr<Target> a1, Ptr<Target> a2, double a3, int a4); Function function;
    KEEP FunctionSlot31(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot31(target, s, function); }
    virtual void Call(int a0, Ptr<Target> a1, Ptr<Target> a2, double a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature32 {
    typedef void (T::*Method)(int a0, Ptr<Target> a1);
    KEEP static void Emit(SignalTarget* t, int a0, Ptr<Target> a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot32 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature32<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot32(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot32(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, Ptr<Target> a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot32 : SlotBase {
    typedef void (*Function)(int a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot32(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot32(target, s, function); }
    virtual void Call(int a0, Ptr<Target> a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature33 {
    typedef Ptr<Target> (T::*Method)(int a0);
    static Ptr<Target> Emit(SignalTarget* t, int a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot33 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature33<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot33(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot33(static_cast<T*>(target), s, method); }
    virtual Ptr<Target> Call(int a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot33 : SlotBase {
    typedef Ptr<Target> (*Function)(int a0); Function function;
    KEEP FunctionSlot33(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot33(target, s, function); }
    virtual Ptr<Target> Call(int a0) const { return function(a0); }
};

template<class T> struct MethodSignature34 {
    typedef int (T::*Method)();
    static int Emit(SignalTarget* t, Method m) { return (static_cast<T*>(t)->*m)(); }
};
template<class T> struct MethodSlot34 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature34<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot34(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 0), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot34(static_cast<T*>(target), s, method); }
    virtual int Call() const { return S::Emit(static_cast<T*>(target), method); }
};
struct FunctionSlot34 : SlotBase {
    typedef int (*Function)(); Function function;
    KEEP FunctionSlot34(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 0), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot34(target, s, function); }
    virtual int Call() const { return function(); }
};

template<class T> struct MethodSignature35 {
    typedef float (T::*Method)();
    static float Emit(SignalTarget* t, Method m) { return (static_cast<T*>(t)->*m)(); }
};
template<class T> struct MethodSlot35 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature35<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot35(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 0), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot35(static_cast<T*>(target), s, method); }
    virtual float Call() const { return S::Emit(static_cast<T*>(target), method); }
};
struct FunctionSlot35 : SlotBase {
    typedef float (*Function)(); Function function;
    KEEP FunctionSlot35(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 0), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot35(target, s, function); }
    virtual float Call() const { return function(); }
};

template<class T> struct MethodSignature36 {
    typedef void (T::*Method)(int a0, int a1, float a2, int a3);
    static void Emit(SignalTarget* t, int a0, int a1, float a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot36 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature36<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot36(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot36(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, float a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot36 : SlotBase {
    typedef void (*Function)(int a0, int a1, float a2, int a3); Function function;
    KEEP FunctionSlot36(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot36(target, s, function); }
    virtual void Call(int a0, int a1, float a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature37 {
    typedef void (T::*Method)(int a0, float a1);
    static void Emit(SignalTarget* t, int a0, float a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot37 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature37<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot37(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot37(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, float a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot37 : SlotBase {
    typedef void (*Function)(int a0, float a1); Function function;
    KEEP FunctionSlot37(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot37(target, s, function); }
    virtual void Call(int a0, float a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature38 {
    typedef void (T::*Method)(int a0, float a1, int a2, int a3);
    static void Emit(SignalTarget* t, int a0, float a1, int a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot38 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature38<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot38(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot38(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, float a1, int a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot38 : SlotBase {
    typedef void (*Function)(int a0, float a1, int a2, int a3); Function function;
    KEEP FunctionSlot38(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot38(target, s, function); }
    virtual void Call(int a0, float a1, int a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature39 {
    typedef int (T::*Method)(int a0);
    static int Emit(SignalTarget* t, int a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot39 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature39<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot39(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot39(static_cast<T*>(target), s, method); }
    virtual int Call(int a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot39 : SlotBase {
    typedef int (*Function)(int a0); Function function;
    KEEP FunctionSlot39(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot39(target, s, function); }
    virtual int Call(int a0) const { return function(a0); }
};

template<class T> struct MethodSignature40 {
    typedef void (T::*Method)(Ptr<Target> a0, bool a1, int a2, int a3, int a4);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, bool a1, int a2, int a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot40 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature40<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot40(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot40(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot40 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, bool a1, int a2, int a3, int a4); Function function;
    KEEP FunctionSlot40(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot40(target, s, function); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature41 {
    typedef void (T::*Method)(int a0, float a1, int a2);
    static void Emit(SignalTarget* t, int a0, float a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot41 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature41<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot41(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot41(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, float a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot41 : SlotBase {
    typedef void (*Function)(int a0, float a1, int a2); Function function;
    KEEP FunctionSlot41(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot41(target, s, function); }
    virtual void Call(int a0, float a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature42 {
    typedef void (T::*Method)(int a0, int a1, bool a2);
    static void Emit(SignalTarget* t, int a0, int a1, bool a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot42 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature42<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot42(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot42(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, bool a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot42 : SlotBase {
    typedef void (*Function)(int a0, int a1, bool a2); Function function;
    KEEP FunctionSlot42(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot42(target, s, function); }
    virtual void Call(int a0, int a1, bool a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature43 {
    typedef void (T::*Method)(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, int a7);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, int a7, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6, a7); }
};
template<class T> struct MethodSlot43 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature43<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot43(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 8), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot43(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, int a7) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, a7, method); }
};
struct FunctionSlot43 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, int a7); Function function;
    KEEP FunctionSlot43(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 8), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot43(target, s, function); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, int a7) const { function(a0, a1, a2, a3, a4, a5, a6, a7); }
};

template<class T> struct MethodSignature44 {
    typedef bool (T::*Method)(int a0, int a1, int a2);
    static bool Emit(SignalTarget* t, int a0, int a1, int a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot44 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature44<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot44(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot44(static_cast<T*>(target), s, method); }
    virtual bool Call(int a0, int a1, int a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot44 : SlotBase {
    typedef bool (*Function)(int a0, int a1, int a2); Function function;
    KEEP FunctionSlot44(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot44(target, s, function); }
    virtual bool Call(int a0, int a1, int a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature45 {
    typedef void (T::*Method)(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6); }
};
template<class T> struct MethodSlot45 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature45<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot45(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 7), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot45(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, method); }
};
struct FunctionSlot45 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6); Function function;
    KEEP FunctionSlot45(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 7), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot45(target, s, function); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2, int a3, int a4, int a5, int a6) const { function(a0, a1, a2, a3, a4, a5, a6); }
};

template<class T> struct MethodSignature46 {
    typedef void (T::*Method)(bool a0, int a1, float a2, int a3, int a4);
    static void Emit(SignalTarget* t, bool a0, int a1, float a2, int a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot46 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature46<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot46(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot46(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, int a1, float a2, int a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot46 : SlotBase {
    typedef void (*Function)(bool a0, int a1, float a2, int a3, int a4); Function function;
    KEEP FunctionSlot46(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot46(target, s, function); }
    virtual void Call(bool a0, int a1, float a2, int a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature47 {
    typedef void (T::*Method)(bool a0, int a1, int a2);
    static void Emit(SignalTarget* t, bool a0, int a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot47 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature47<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot47(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot47(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, int a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot47 : SlotBase {
    typedef void (*Function)(bool a0, int a1, int a2); Function function;
    KEEP FunctionSlot47(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot47(target, s, function); }
    virtual void Call(bool a0, int a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature48 {
    typedef void (T::*Method)(int a0, int a1, int a2, int a3, int a4, int a5);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, int a3, int a4, int a5, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5); }
};
template<class T> struct MethodSlot48 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature48<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot48(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 6), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot48(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, int a3, int a4, int a5) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, method); }
};
struct FunctionSlot48 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, int a3, int a4, int a5); Function function;
    KEEP FunctionSlot48(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 6), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot48(target, s, function); }
    virtual void Call(int a0, int a1, int a2, int a3, int a4, int a5) const { function(a0, a1, a2, a3, a4, a5); }
};

template<class T> struct MethodSignature49 {
    typedef void (T::*Method)(double a0);
    static void Emit(SignalTarget* t, double a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot49 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature49<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot49(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot49(static_cast<T*>(target), s, method); }
    virtual void Call(double a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot49 : SlotBase {
    typedef void (*Function)(double a0); Function function;
    KEEP FunctionSlot49(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot49(target, s, function); }
    virtual void Call(double a0) const { function(a0); }
};

template<class T> struct MethodSignature50 {
    typedef void (T::*Method)(float a0, bool a1);
    static void Emit(SignalTarget* t, float a0, bool a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot50 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature50<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot50(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot50(static_cast<T*>(target), s, method); }
    virtual void Call(float a0, bool a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot50 : SlotBase {
    typedef void (*Function)(float a0, bool a1); Function function;
    KEEP FunctionSlot50(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot50(target, s, function); }
    virtual void Call(float a0, bool a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature51 {
    typedef int (T::*Method)(int a0, int a1, int a2, float a3, int a4, int a5, Ptr<Target> a6, bool a7);
    KEEP static int Emit(SignalTarget* t, int a0, int a1, int a2, float a3, int a4, int a5, Ptr<Target> a6, bool a7, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6, a7); }
};
template<class T> struct MethodSlot51 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature51<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot51(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 8), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot51(static_cast<T*>(target), s, method); }
    virtual int Call(int a0, int a1, int a2, float a3, int a4, int a5, Ptr<Target> a6, bool a7) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, a7, method); }
};
struct FunctionSlot51 : SlotBase {
    typedef int (*Function)(int a0, int a1, int a2, float a3, int a4, int a5, Ptr<Target> a6, bool a7); Function function;
    KEEP FunctionSlot51(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 8), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot51(target, s, function); }
    virtual int Call(int a0, int a1, int a2, float a3, int a4, int a5, Ptr<Target> a6, bool a7) const { return function(a0, a1, a2, a3, a4, a5, a6, a7); }
};

template<class T> struct MethodSignature52 {
    typedef int (T::*Method)(int a0, int a1, bool a2, int a3);
    static int Emit(SignalTarget* t, int a0, int a1, bool a2, int a3, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot52 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature52<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot52(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot52(static_cast<T*>(target), s, method); }
    virtual int Call(int a0, int a1, bool a2, int a3) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot52 : SlotBase {
    typedef int (*Function)(int a0, int a1, bool a2, int a3); Function function;
    KEEP FunctionSlot52(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot52(target, s, function); }
    virtual int Call(int a0, int a1, bool a2, int a3) const { return function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature53 {
    typedef void (T::*Method)(int a0, int a1, float a2, float a3, int a4);
    static void Emit(SignalTarget* t, int a0, int a1, float a2, float a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot53 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature53<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot53(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot53(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, float a2, float a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot53 : SlotBase {
    typedef void (*Function)(int a0, int a1, float a2, float a3, int a4); Function function;
    KEEP FunctionSlot53(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot53(target, s, function); }
    virtual void Call(int a0, int a1, float a2, float a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature54 {
    typedef void (T::*Method)(int a0, int a1, float a2, float a3, int a4, int a5);
    static void Emit(SignalTarget* t, int a0, int a1, float a2, float a3, int a4, int a5, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5); }
};
template<class T> struct MethodSlot54 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature54<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot54(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 6), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot54(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, float a2, float a3, int a4, int a5) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, method); }
};
struct FunctionSlot54 : SlotBase {
    typedef void (*Function)(int a0, int a1, float a2, float a3, int a4, int a5); Function function;
    KEEP FunctionSlot54(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 6), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot54(target, s, function); }
    virtual void Call(int a0, int a1, float a2, float a3, int a4, int a5) const { function(a0, a1, a2, a3, a4, a5); }
};

template<class T> struct MethodSignature55 {
    typedef void (T::*Method)(int a0, int a1, double a2);
    static void Emit(SignalTarget* t, int a0, int a1, double a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot55 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature55<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot55(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot55(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, double a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot55 : SlotBase {
    typedef void (*Function)(int a0, int a1, double a2); Function function;
    KEEP FunctionSlot55(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot55(target, s, function); }
    virtual void Call(int a0, int a1, double a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature56 {
    typedef void (T::*Method)(float a0);
    static void Emit(SignalTarget* t, float a0, Method m) { (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot56 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature56<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot56(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot56(static_cast<T*>(target), s, method); }
    virtual void Call(float a0) const { S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot56 : SlotBase {
    typedef void (*Function)(float a0); Function function;
    KEEP FunctionSlot56(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot56(target, s, function); }
    virtual void Call(float a0) const { function(a0); }
};

template<class T> struct MethodSignature57 {
    typedef bool (T::*Method)(int a0, bool a1);
    static bool Emit(SignalTarget* t, int a0, bool a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot57 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature57<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot57(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot57(static_cast<T*>(target), s, method); }
    virtual bool Call(int a0, bool a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot57 : SlotBase {
    typedef bool (*Function)(int a0, bool a1); Function function;
    KEEP FunctionSlot57(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot57(target, s, function); }
    virtual bool Call(int a0, bool a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature58 {
    typedef Ptr<Target> (T::*Method)();
    static Ptr<Target> Emit(SignalTarget* t, Method m) { return (static_cast<T*>(t)->*m)(); }
};
template<class T> struct MethodSlot58 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature58<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot58(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 0), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot58(static_cast<T*>(target), s, method); }
    virtual Ptr<Target> Call() const { return S::Emit(static_cast<T*>(target), method); }
};
struct FunctionSlot58 : SlotBase {
    typedef Ptr<Target> (*Function)(); Function function;
    KEEP FunctionSlot58(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 0), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot58(target, s, function); }
    virtual Ptr<Target> Call() const { return function(); }
};

template<class T> struct MethodSignature59 {
    typedef int (T::*Method)(int a0, int a1, int a2, int a3);
    static int Emit(SignalTarget* t, int a0, int a1, int a2, int a3, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot59 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature59<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot59(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot59(static_cast<T*>(target), s, method); }
    virtual int Call(int a0, int a1, int a2, int a3) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot59 : SlotBase {
    typedef int (*Function)(int a0, int a1, int a2, int a3); Function function;
    KEEP FunctionSlot59(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot59(target, s, function); }
    virtual int Call(int a0, int a1, int a2, int a3) const { return function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature60 {
    typedef bool (T::*Method)(float a0);
    static bool Emit(SignalTarget* t, float a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot60 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature60<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot60(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot60(static_cast<T*>(target), s, method); }
    virtual bool Call(float a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot60 : SlotBase {
    typedef bool (*Function)(float a0); Function function;
    KEEP FunctionSlot60(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot60(target, s, function); }
    virtual bool Call(float a0) const { return function(a0); }
};

template<class T> struct MethodSignature61 {
    typedef void (T::*Method)(int a0, int a1, int a2, int a3, bool a4);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, int a3, bool a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot61 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature61<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot61(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot61(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, int a3, bool a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot61 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, int a3, bool a4); Function function;
    KEEP FunctionSlot61(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot61(target, s, function); }
    virtual void Call(int a0, int a1, int a2, int a3, bool a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature62 {
    typedef void (T::*Method)(int a0, int a1, int a2, float a3);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, float a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot62 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature62<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot62(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot62(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, float a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot62 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, float a3); Function function;
    KEEP FunctionSlot62(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot62(target, s, function); }
    virtual void Call(int a0, int a1, int a2, float a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature63 {
    typedef void (T::*Method)(bool a0, double a1, double a2);
    static void Emit(SignalTarget* t, bool a0, double a1, double a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot63 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature63<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot63(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot63(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, double a1, double a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot63 : SlotBase {
    typedef void (*Function)(bool a0, double a1, double a2); Function function;
    KEEP FunctionSlot63(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot63(target, s, function); }
    virtual void Call(bool a0, double a1, double a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature64 {
    typedef void (T::*Method)(Dynel a0, Dynel a1);
    KEEP static void Emit(SignalTarget* t, Dynel a0, Dynel a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot64 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature64<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot64(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot64(static_cast<T*>(target), s, method); }
    virtual void Call(Dynel a0, Dynel a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot64 : SlotBase {
    typedef void (*Function)(Dynel a0, Dynel a1); Function function;
    KEEP FunctionSlot64(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot64(target, s, function); }
    virtual void Call(Dynel a0, Dynel a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature65 {
    typedef void (T::*Method)(bool a0, Ptr<Target> a1);
    KEEP static void Emit(SignalTarget* t, bool a0, Ptr<Target> a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot65 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature65<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot65(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot65(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, Ptr<Target> a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot65 : SlotBase {
    typedef void (*Function)(bool a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot65(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot65(target, s, function); }
    virtual void Call(bool a0, Ptr<Target> a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature66 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, int a2, int a3);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, int a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot66 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature66<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot66(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot66(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, int a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot66 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, int a2, int a3); Function function;
    KEEP FunctionSlot66(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot66(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, int a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature67 {
    typedef bool (T::*Method)(Ptr<Target> a0, Ptr<Target> a1, int a2);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, int a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot67 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature67<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot67(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot67(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot67 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, Ptr<Target> a1, int a2); Function function;
    KEEP FunctionSlot67(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot67(target, s, function); }
    virtual bool Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature68 {
    typedef float (T::*Method)(Ptr<Target> a0, Ptr<Target> a1);
    KEEP static float Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot68 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature68<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot68(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot68(static_cast<T*>(target), s, method); }
    virtual float Call(Ptr<Target> a0, Ptr<Target> a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot68 : SlotBase {
    typedef float (*Function)(Ptr<Target> a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot68(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot68(target, s, function); }
    virtual float Call(Ptr<Target> a0, Ptr<Target> a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature69 {
    typedef bool (T::*Method)(Ptr<Target> a0, int a1);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, int a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot69 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature69<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot69(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot69(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, int a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot69 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, int a1); Function function;
    KEEP FunctionSlot69(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot69(target, s, function); }
    virtual bool Call(Ptr<Target> a0, int a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature70 {
    typedef void (T::*Method)(int a0, Ptr<Target> a1, int a2, int a3, Ptr<Target> a4);
    KEEP static void Emit(SignalTarget* t, int a0, Ptr<Target> a1, int a2, int a3, Ptr<Target> a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot70 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature70<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot70(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot70(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, Ptr<Target> a1, int a2, int a3, Ptr<Target> a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot70 : SlotBase {
    typedef void (*Function)(int a0, Ptr<Target> a1, int a2, int a3, Ptr<Target> a4); Function function;
    KEEP FunctionSlot70(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot70(target, s, function); }
    virtual void Call(int a0, Ptr<Target> a1, int a2, int a3, Ptr<Target> a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature71 {
    typedef bool (T::*Method)(Ptr<Target> a0, int a1, int a2, int a3);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, int a3, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot71 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature71<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot71(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot71(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, int a1, int a2, int a3) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot71 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, int a1, int a2, int a3); Function function;
    KEEP FunctionSlot71(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot71(target, s, function); }
    virtual bool Call(Ptr<Target> a0, int a1, int a2, int a3) const { return function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature72 {
    typedef bool (T::*Method)(Ptr<Target> a0, int a1, int a2);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot72 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature72<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot72(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot72(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, int a1, int a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot72 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, int a1, int a2); Function function;
    KEEP FunctionSlot72(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot72(target, s, function); }
    virtual bool Call(Ptr<Target> a0, int a1, int a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature73 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, int a4);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot73 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature73<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot73(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot73(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot73 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, int a4); Function function;
    KEEP FunctionSlot73(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot73(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, Ptr<Target> a2, Ptr<Target> a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature74 {
    typedef bool (T::*Method)(Ptr<Target> a0);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, Method m) { return (static_cast<T*>(t)->*m)(a0); }
};
template<class T> struct MethodSlot74 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature74<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot74(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 1), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot74(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0) const { return S::Emit(static_cast<T*>(target), a0, method); }
};
struct FunctionSlot74 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0); Function function;
    KEEP FunctionSlot74(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 1), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot74(target, s, function); }
    virtual bool Call(Ptr<Target> a0) const { return function(a0); }
};

template<class T> struct MethodSignature75 {
    typedef Ptr<Target> (T::*Method)(int a0, int a1);
    static Ptr<Target> Emit(SignalTarget* t, int a0, int a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot75 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature75<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot75(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot75(static_cast<T*>(target), s, method); }
    virtual Ptr<Target> Call(int a0, int a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot75 : SlotBase {
    typedef Ptr<Target> (*Function)(int a0, int a1); Function function;
    KEEP FunctionSlot75(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot75(target, s, function); }
    virtual Ptr<Target> Call(int a0, int a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature76 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, int a2, int a3, int a4);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, int a2, int a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot76 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature76<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot76(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot76(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, int a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot76 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, int a2, int a3, int a4); Function function;
    KEEP FunctionSlot76(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot76(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, int a2, int a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature77 {
    typedef void (T::*Method)(bool a0, bool a1);
    static void Emit(SignalTarget* t, bool a0, bool a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot77 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature77<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot77(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot77(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, bool a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot77 : SlotBase {
    typedef void (*Function)(bool a0, bool a1); Function function;
    KEEP FunctionSlot77(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot77(target, s, function); }
    virtual void Call(bool a0, bool a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature78 {
    typedef void (T::*Method)(Ptr<Target> a0, int a1, bool a2);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, int a1, bool a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot78 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature78<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot78(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot78(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, int a1, bool a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot78 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, int a1, bool a2); Function function;
    KEEP FunctionSlot78(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot78(target, s, function); }
    virtual void Call(Ptr<Target> a0, int a1, bool a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature79 {
    typedef Ptr<Target> (T::*Method)(Ptr<Target> a0, Ptr<Target> a1);
    KEEP static Ptr<Target> Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot79 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature79<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot79(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot79(static_cast<T*>(target), s, method); }
    virtual Ptr<Target> Call(Ptr<Target> a0, Ptr<Target> a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot79 : SlotBase {
    typedef Ptr<Target> (*Function)(Ptr<Target> a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot79(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot79(target, s, function); }
    virtual Ptr<Target> Call(Ptr<Target> a0, Ptr<Target> a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature80 {
    typedef int (T::*Method)(Ptr<Target> a0, Ptr<Target> a1);
    KEEP static int Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, Method m) { return (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot80 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature80<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot80(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot80(static_cast<T*>(target), s, method); }
    virtual int Call(Ptr<Target> a0, Ptr<Target> a1) const { return S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot80 : SlotBase {
    typedef int (*Function)(Ptr<Target> a0, Ptr<Target> a1); Function function;
    KEEP FunctionSlot80(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot80(target, s, function); }
    virtual int Call(Ptr<Target> a0, Ptr<Target> a1) const { return function(a0, a1); }
};

template<class T> struct MethodSignature81 {
    typedef int (T::*Method)(Ptr<Target> a0, Ptr<Target> a1, Ptr<Target> a2);
    KEEP static int Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, Ptr<Target> a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot81 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature81<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot81(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot81(static_cast<T*>(target), s, method); }
    virtual int Call(Ptr<Target> a0, Ptr<Target> a1, Ptr<Target> a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot81 : SlotBase {
    typedef int (*Function)(Ptr<Target> a0, Ptr<Target> a1, Ptr<Target> a2); Function function;
    KEEP FunctionSlot81(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot81(target, s, function); }
    virtual int Call(Ptr<Target> a0, Ptr<Target> a1, Ptr<Target> a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature82 {
    typedef float (T::*Method)(Ptr<Target> a0, Ptr<Target> a1, int a2);
    KEEP static float Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, int a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot82 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature82<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot82(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot82(static_cast<T*>(target), s, method); }
    virtual float Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot82 : SlotBase {
    typedef float (*Function)(Ptr<Target> a0, Ptr<Target> a1, int a2); Function function;
    KEEP FunctionSlot82(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot82(target, s, function); }
    virtual float Call(Ptr<Target> a0, Ptr<Target> a1, int a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature83 {
    typedef void (T::*Method)(int a0, int a1, bool a2, bool a3);
    static void Emit(SignalTarget* t, int a0, int a1, bool a2, bool a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot83 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature83<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot83(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot83(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, bool a2, bool a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot83 : SlotBase {
    typedef void (*Function)(int a0, int a1, bool a2, bool a3); Function function;
    KEEP FunctionSlot83(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot83(target, s, function); }
    virtual void Call(int a0, int a1, bool a2, bool a3) const { function(a0, a1, a2, a3); }
};

template<class T> struct MethodSignature84 {
    typedef bool (T::*Method)(Ptr<Target> a0, int a1, Ptr<Target> a2);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, int a1, Ptr<Target> a2, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot84 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature84<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot84(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot84(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, int a1, Ptr<Target> a2) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot84 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, int a1, Ptr<Target> a2); Function function;
    KEEP FunctionSlot84(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot84(target, s, function); }
    virtual bool Call(Ptr<Target> a0, int a1, Ptr<Target> a2) const { return function(a0, a1, a2); }
};

template<class T> struct MethodSignature85 {
    typedef bool (T::*Method)(Ptr<Target> a0, Ptr<Target> a1, int a2, int a3, int a4, int a5);
    KEEP static bool Emit(SignalTarget* t, Ptr<Target> a0, Ptr<Target> a1, int a2, int a3, int a4, int a5, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5); }
};
template<class T> struct MethodSlot85 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature85<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot85(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 6), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot85(static_cast<T*>(target), s, method); }
    virtual bool Call(Ptr<Target> a0, Ptr<Target> a1, int a2, int a3, int a4, int a5) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, method); }
};
struct FunctionSlot85 : SlotBase {
    typedef bool (*Function)(Ptr<Target> a0, Ptr<Target> a1, int a2, int a3, int a4, int a5); Function function;
    KEEP FunctionSlot85(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 6), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot85(target, s, function); }
    virtual bool Call(Ptr<Target> a0, Ptr<Target> a1, int a2, int a3, int a4, int a5) const { return function(a0, a1, a2, a3, a4, a5); }
};

template<class T> struct MethodSignature86 {
    typedef void (T::*Method)(Ptr<Target> a0, float a1, bool a2);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, float a1, bool a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot86 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature86<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot86(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot86(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, float a1, bool a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot86 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, float a1, bool a2); Function function;
    KEEP FunctionSlot86(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot86(target, s, function); }
    virtual void Call(Ptr<Target> a0, float a1, bool a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature87 {
    typedef void (T::*Method)(Ptr<Target> a0, bool a1, int a2);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, bool a1, int a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot87 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature87<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot87(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot87(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot87 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, bool a1, int a2); Function function;
    KEEP FunctionSlot87(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot87(target, s, function); }
    virtual void Call(Ptr<Target> a0, bool a1, int a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature88 {
    typedef Ptr<Target> (T::*Method)(int a0, int a1, int a2, int a3, int a4, int a5, float a6, int a7, int a8);
    static Ptr<Target> Emit(SignalTarget* t, int a0, int a1, int a2, int a3, int a4, int a5, float a6, int a7, int a8, Method m) { return (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6, a7, a8); }
};
template<class T> struct MethodSlot88 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature88<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot88(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 9), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot88(static_cast<T*>(target), s, method); }
    virtual Ptr<Target> Call(int a0, int a1, int a2, int a3, int a4, int a5, float a6, int a7, int a8) const { return S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, a7, a8, method); }
};
struct FunctionSlot88 : SlotBase {
    typedef Ptr<Target> (*Function)(int a0, int a1, int a2, int a3, int a4, int a5, float a6, int a7, int a8); Function function;
    KEEP FunctionSlot88(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 9), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot88(target, s, function); }
    virtual Ptr<Target> Call(int a0, int a1, int a2, int a3, int a4, int a5, float a6, int a7, int a8) const { return function(a0, a1, a2, a3, a4, a5, a6, a7, a8); }
};

template<class T> struct MethodSignature89 {
    typedef void (T::*Method)(bool a0, float a1, float a2);
    static void Emit(SignalTarget* t, bool a0, float a1, float a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot89 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature89<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot89(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot89(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, float a1, float a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot89 : SlotBase {
    typedef void (*Function)(bool a0, float a1, float a2); Function function;
    KEEP FunctionSlot89(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot89(target, s, function); }
    virtual void Call(bool a0, float a1, float a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature90 {
    typedef void (T::*Method)(Dynel a0, int a1);
    KEEP static void Emit(SignalTarget* t, Dynel a0, int a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot90 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature90<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot90(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot90(static_cast<T*>(target), s, method); }
    virtual void Call(Dynel a0, int a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot90 : SlotBase {
    typedef void (*Function)(Dynel a0, int a1); Function function;
    KEEP FunctionSlot90(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot90(target, s, function); }
    virtual void Call(Dynel a0, int a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature91 {
    typedef void (T::*Method)(bool a0, int a1);
    static void Emit(SignalTarget* t, bool a0, int a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot91 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature91<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot91(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot91(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, int a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot91 : SlotBase {
    typedef void (*Function)(bool a0, int a1); Function function;
    KEEP FunctionSlot91(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot91(target, s, function); }
    virtual void Call(bool a0, int a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature92 {
    typedef void (T::*Method)(double a0, bool a1);
    static void Emit(SignalTarget* t, double a0, bool a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot92 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature92<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot92(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot92(static_cast<T*>(target), s, method); }
    virtual void Call(double a0, bool a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot92 : SlotBase {
    typedef void (*Function)(double a0, bool a1); Function function;
    KEEP FunctionSlot92(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot92(target, s, function); }
    virtual void Call(double a0, bool a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature93 {
    typedef void (T::*Method)(bool a0, int a1, int a2, int a3, int a4, int a5, int a6);
    static void Emit(SignalTarget* t, bool a0, int a1, int a2, int a3, int a4, int a5, int a6, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5, a6); }
};
template<class T> struct MethodSlot93 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature93<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot93(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 7), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot93(static_cast<T*>(target), s, method); }
    virtual void Call(bool a0, int a1, int a2, int a3, int a4, int a5, int a6) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, a6, method); }
};
struct FunctionSlot93 : SlotBase {
    typedef void (*Function)(bool a0, int a1, int a2, int a3, int a4, int a5, int a6); Function function;
    KEEP FunctionSlot93(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 7), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot93(target, s, function); }
    virtual void Call(bool a0, int a1, int a2, int a3, int a4, int a5, int a6) const { function(a0, a1, a2, a3, a4, a5, a6); }
};

template<class T> struct MethodSignature94 {
    typedef void (T::*Method)(Ptr<Target> a0, float a1);
    KEEP static void Emit(SignalTarget* t, Ptr<Target> a0, float a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot94 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature94<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot94(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot94(static_cast<T*>(target), s, method); }
    virtual void Call(Ptr<Target> a0, float a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot94 : SlotBase {
    typedef void (*Function)(Ptr<Target> a0, float a1); Function function;
    KEEP FunctionSlot94(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot94(target, s, function); }
    virtual void Call(Ptr<Target> a0, float a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature95 {
    typedef void (T::*Method)(int a0, int a1, bool a2, float a3, float a4, float a5);
    static void Emit(SignalTarget* t, int a0, int a1, bool a2, float a3, float a4, float a5, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4, a5); }
};
template<class T> struct MethodSlot95 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature95<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot95(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 6), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot95(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, bool a2, float a3, float a4, float a5) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, a5, method); }
};
struct FunctionSlot95 : SlotBase {
    typedef void (*Function)(int a0, int a1, bool a2, float a3, float a4, float a5); Function function;
    KEEP FunctionSlot95(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 6), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot95(target, s, function); }
    virtual void Call(int a0, int a1, bool a2, float a3, float a4, float a5) const { function(a0, a1, a2, a3, a4, a5); }
};

template<class T> struct MethodSignature96 {
    typedef void (T::*Method)(int a0, int a1, int a2, float a3, int a4);
    static void Emit(SignalTarget* t, int a0, int a1, int a2, float a3, int a4, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3, a4); }
};
template<class T> struct MethodSlot96 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature96<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot96(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 5), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot96(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, int a1, int a2, float a3, int a4) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, a4, method); }
};
struct FunctionSlot96 : SlotBase {
    typedef void (*Function)(int a0, int a1, int a2, float a3, int a4); Function function;
    KEEP FunctionSlot96(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 5), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot96(target, s, function); }
    virtual void Call(int a0, int a1, int a2, float a3, int a4) const { function(a0, a1, a2, a3, a4); }
};

template<class T> struct MethodSignature97 {
    typedef void (T::*Method)(float a0, float a1);
    static void Emit(SignalTarget* t, float a0, float a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot97 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature97<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot97(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot97(static_cast<T*>(target), s, method); }
    virtual void Call(float a0, float a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot97 : SlotBase {
    typedef void (*Function)(float a0, float a1); Function function;
    KEEP FunctionSlot97(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot97(target, s, function); }
    virtual void Call(float a0, float a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature98 {
    typedef void (T::*Method)(double a0, bool a1, Ptr<Target> a2);
    KEEP static void Emit(SignalTarget* t, double a0, bool a1, Ptr<Target> a2, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2); }
};
template<class T> struct MethodSlot98 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature98<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot98(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 3), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot98(static_cast<T*>(target), s, method); }
    virtual void Call(double a0, bool a1, Ptr<Target> a2) const { S::Emit(static_cast<T*>(target), a0, a1, a2, method); }
};
struct FunctionSlot98 : SlotBase {
    typedef void (*Function)(double a0, bool a1, Ptr<Target> a2); Function function;
    KEEP FunctionSlot98(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 3), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot98(target, s, function); }
    virtual void Call(double a0, bool a1, Ptr<Target> a2) const { function(a0, a1, a2); }
};

template<class T> struct MethodSignature99 {
    typedef void (T::*Method)(float a0, double a1);
    static void Emit(SignalTarget* t, float a0, double a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot99 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature99<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot99(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot99(static_cast<T*>(target), s, method); }
    virtual void Call(float a0, double a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot99 : SlotBase {
    typedef void (*Function)(float a0, double a1); Function function;
    KEEP FunctionSlot99(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot99(target, s, function); }
    virtual void Call(float a0, double a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature100 {
    typedef void (T::*Method)(double a0, int a1);
    static void Emit(SignalTarget* t, double a0, int a1, Method m) { (static_cast<T*>(t)->*m)(a0, a1); }
};
template<class T> struct MethodSlot100 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature100<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot100(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 2), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot100(static_cast<T*>(target), s, method); }
    virtual void Call(double a0, int a1) const { S::Emit(static_cast<T*>(target), a0, a1, method); }
};
struct FunctionSlot100 : SlotBase {
    typedef void (*Function)(double a0, int a1); Function function;
    KEEP FunctionSlot100(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 2), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot100(target, s, function); }
    virtual void Call(double a0, int a1) const { function(a0, a1); }
};

template<class T> struct MethodSignature101 {
    typedef void (T::*Method)(int a0, Ptr<Target> a1, int a2, Ptr<Target> a3);
    KEEP static void Emit(SignalTarget* t, int a0, Ptr<Target> a1, int a2, Ptr<Target> a3, Method m) { (static_cast<T*>(t)->*m)(a0, a1, a2, a3); }
};
template<class T> struct MethodSlot101 : SlotBase {
    enum { whole = sizeof(T) }; typedef MethodSignature101<T> S; typedef typename S::Method Method; Method method;
    KEEP MethodSlot101(T* owner, SignalBase* s, Method m) : SlotBase(owner, s, 4), method(m) {}
    virtual SlotBase* Clone(SignalBase* s) { return new MethodSlot101(static_cast<T*>(target), s, method); }
    virtual void Call(int a0, Ptr<Target> a1, int a2, Ptr<Target> a3) const { S::Emit(static_cast<T*>(target), a0, a1, a2, a3, method); }
};
struct FunctionSlot101 : SlotBase {
    typedef void (*Function)(int a0, Ptr<Target> a1, int a2, Ptr<Target> a3); Function function;
    KEEP FunctionSlot101(SignalTarget* owner, SignalBase* s, Function f) : SlotBase(owner, s, 4), function(f) {}
    virtual SlotBase* Clone(SignalBase* s) { return new FunctionSlot101(target, s, function); }
    virtual void Call(int a0, Ptr<Target> a1, int a2, Ptr<Target> a3) const { function(a0, a1, a2, a3); }
};
void (* volatile k_signal[])(int) = {
    use<MethodSlot0<Single >, Single, MethodSignature0<Single >::Method>,
    use<MethodSlot1<Multi<16> >, Multi<16>, MethodSignature1<Multi<16> >::Method>,
    use<MethodSlot2<Multi<16> >, Multi<16>, MethodSignature2<Multi<16> >::Method>,
    use<MethodSlot2<Multi<48> >, Multi<48>, MethodSignature2<Multi<48> >::Method>,
    use<FunctionSlot3, SignalTarget, FunctionSlot3::Function>,
    use<FunctionSlot4, SignalTarget, FunctionSlot4::Function>,
    use<FunctionSlot2, SignalTarget, FunctionSlot2::Function>,
    use<MethodSlot2<Single >, Single, MethodSignature2<Single >::Method>,
    use<FunctionSlot5, SignalTarget, FunctionSlot5::Function>,
    use<MethodSlot6<Single >, Single, MethodSignature6<Single >::Method>,
    use<MethodSlot4<Single >, Single, MethodSignature4<Single >::Method>,
    use<MethodSlot4<Far<128> >, Far<128>, MethodSignature4<Far<128> >::Method>,
    use<MethodSlot7<Single >, Single, MethodSignature7<Single >::Method>,
    use<MethodSlot8<Single >, Single, MethodSignature8<Single >::Method>,
    use<FunctionSlot8, SignalTarget, FunctionSlot8::Function>,
    use<FunctionSlot6, SignalTarget, FunctionSlot6::Function>,
    use<FunctionSlot9, SignalTarget, FunctionSlot9::Function>,
    use<MethodSlot10<Single >, Single, MethodSignature10<Single >::Method>,
    use<MethodSlot11<Far<128> >, Far<128>, MethodSignature11<Far<128> >::Method>,
    use<MethodSlot10<Far<128> >, Far<128>, MethodSignature10<Far<128> >::Method>,
    use<FunctionSlot12, SignalTarget, FunctionSlot12::Function>,
    use<FunctionSlot10, SignalTarget, FunctionSlot10::Function>,
    use<MethodSlot13<Multi<32> >, Multi<32>, MethodSignature13<Multi<32> >::Method>,
    use<MethodSlot2<Multi<32> >, Multi<32>, MethodSignature2<Multi<32> >::Method>,
    use<MethodSlot14<Multi<16> >, Multi<16>, MethodSignature14<Multi<16> >::Method>,
    use<MethodSlot15<Multi<16> >, Multi<16>, MethodSignature15<Multi<16> >::Method>,
    use<MethodSlot2<Multi<8> >, Multi<8>, MethodSignature2<Multi<8> >::Method>,
    use<MethodSlot4<Multi<8> >, Multi<8>, MethodSignature4<Multi<8> >::Method>,
    use<MethodSlot16<Single >, Single, MethodSignature16<Single >::Method>,
    use<MethodSlot17<Far<0> >, Far<0>, MethodSignature17<Far<0> >::Method>,
    use<MethodSlot6<Far<0> >, Far<0>, MethodSignature6<Far<0> >::Method>,
    use<MethodSlot4<Far<0> >, Far<0>, MethodSignature4<Far<0> >::Method>,
    use<MethodSlot18<Single >, Single, MethodSignature18<Single >::Method>,
    use<MethodSlot19<Single >, Single, MethodSignature19<Single >::Method>,
    use<MethodSlot11<Single >, Single, MethodSignature11<Single >::Method>,
    use<MethodSlot20<Single >, Single, MethodSignature20<Single >::Method>,
    use<MethodSlot17<Multi<0> >, Multi<0>, MethodSignature17<Multi<0> >::Method>,
    use<MethodSlot11<Multi<0> >, Multi<0>, MethodSignature11<Multi<0> >::Method>,
    use<MethodSlot4<Multi<0> >, Multi<0>, MethodSignature4<Multi<0> >::Method>,
    use<MethodSlot11<Multi<16> >, Multi<16>, MethodSignature11<Multi<16> >::Method>,
    use<MethodSlot10<Multi<16> >, Multi<16>, MethodSignature10<Multi<16> >::Method>,
    use<MethodSlot2<Multi<148> >, Multi<148>, MethodSignature2<Multi<148> >::Method>,
    use<FunctionSlot21, SignalTarget, FunctionSlot21::Function>,
    use<MethodSlot6<Multi<148> >, Multi<148>, MethodSignature6<Multi<148> >::Method>,
    use<MethodSlot22<Multi<148> >, Multi<148>, MethodSignature22<Multi<148> >::Method>,
    use<MethodSlot23<Multi<104> >, Multi<104>, MethodSignature23<Multi<104> >::Method>,
    use<MethodSlot24<Multi<104> >, Multi<104>, MethodSignature24<Multi<104> >::Method>,
    use<MethodSlot25<Multi<104> >, Multi<104>, MethodSignature25<Multi<104> >::Method>,
    use<MethodSlot26<Multi<104> >, Multi<104>, MethodSignature26<Multi<104> >::Method>,
    use<MethodSlot2<Multi<104> >, Multi<104>, MethodSignature2<Multi<104> >::Method>,
    use<MethodSlot27<Multi<104> >, Multi<104>, MethodSignature27<Multi<104> >::Method>,
    use<MethodSlot1<Single >, Single, MethodSignature1<Single >::Method>,
    use<MethodSlot3<Single >, Single, MethodSignature3<Single >::Method>,
    use<MethodSlot6<Multi<16> >, Multi<16>, MethodSignature6<Multi<16> >::Method>,
    use<MethodSlot0<Multi<16> >, Multi<16>, MethodSignature0<Multi<16> >::Method>,
    use<MethodSlot4<Multi<16> >, Multi<16>, MethodSignature4<Multi<16> >::Method>,
    use<MethodSlot19<Multi<16> >, Multi<16>, MethodSignature19<Multi<16> >::Method>,
    use<MethodSlot28<Single >, Single, MethodSignature28<Single >::Method>,
    use<MethodSlot22<Single >, Single, MethodSignature22<Single >::Method>,
    use<MethodSlot12<Single >, Single, MethodSignature12<Single >::Method>,
    use<MethodSlot15<Single >, Single, MethodSignature15<Single >::Method>,
    use<MethodSlot29<Single >, Single, MethodSignature29<Single >::Method>,
    use<MethodSlot21<Single >, Single, MethodSignature21<Single >::Method>,
    use<MethodSlot30<Single >, Single, MethodSignature30<Single >::Method>,
    use<MethodSlot31<Single >, Single, MethodSignature31<Single >::Method>,
    use<MethodSlot2<Multi<0> >, Multi<0>, MethodSignature2<Multi<0> >::Method>,
    use<FunctionSlot0, SignalTarget, FunctionSlot0::Function>,
    use<FunctionSlot1, SignalTarget, FunctionSlot1::Function>,
    use<MethodSlot27<Multi<0> >, Multi<0>, MethodSignature27<Multi<0> >::Method>,
    use<MethodSlot32<Single >, Single, MethodSignature32<Single >::Method>,
    use<MethodSlot6<Multi<104> >, Multi<104>, MethodSignature6<Multi<104> >::Method>,
    use<MethodSlot4<Multi<104> >, Multi<104>, MethodSignature4<Multi<104> >::Method>,
    use<MethodSlot12<Multi<104> >, Multi<104>, MethodSignature12<Multi<104> >::Method>,
    use<FunctionSlot33, SignalTarget, FunctionSlot33::Function>,
    use<MethodSlot8<Multi<0> >, Multi<0>, MethodSignature8<Multi<0> >::Method>,
    use<MethodSlot34<Multi<0> >, Multi<0>, MethodSignature34<Multi<0> >::Method>,
    use<MethodSlot35<Multi<0> >, Multi<0>, MethodSignature35<Multi<0> >::Method>,
    use<MethodSlot36<Multi<0> >, Multi<0>, MethodSignature36<Multi<0> >::Method>,
    use<MethodSlot21<Multi<0> >, Multi<0>, MethodSignature21<Multi<0> >::Method>,
    use<MethodSlot37<Multi<0> >, Multi<0>, MethodSignature37<Multi<0> >::Method>,
    use<MethodSlot38<Multi<0> >, Multi<0>, MethodSignature38<Multi<0> >::Method>,
    use<MethodSlot39<Single >, Single, MethodSignature39<Single >::Method>,
    use<MethodSlot34<Single >, Single, MethodSignature34<Single >::Method>,
    use<MethodSlot33<Single >, Single, MethodSignature33<Single >::Method>,
    use<MethodSlot40<Multi<0> >, Multi<0>, MethodSignature40<Multi<0> >::Method>,
    use<MethodSlot8<Multi<16> >, Multi<16>, MethodSignature8<Multi<16> >::Method>,
    use<MethodSlot41<Multi<16> >, Multi<16>, MethodSignature41<Multi<16> >::Method>,
    use<MethodSlot42<Multi<16> >, Multi<16>, MethodSignature42<Multi<16> >::Method>,
    use<MethodSlot28<Multi<16> >, Multi<16>, MethodSignature28<Multi<16> >::Method>,
    use<MethodSlot30<Multi<0> >, Multi<0>, MethodSignature30<Multi<0> >::Method>,
    use<MethodSlot6<Multi<0> >, Multi<0>, MethodSignature6<Multi<0> >::Method>,
    use<MethodSlot37<Multi<56> >, Multi<56>, MethodSignature37<Multi<56> >::Method>,
    use<MethodSlot28<Multi<0> >, Multi<0>, MethodSignature28<Multi<0> >::Method>,
    use<MethodSlot42<Multi<0> >, Multi<0>, MethodSignature42<Multi<0> >::Method>,
    use<MethodSlot43<Multi<0> >, Multi<0>, MethodSignature43<Multi<0> >::Method>,
    use<MethodSlot44<Multi<0> >, Multi<0>, MethodSignature44<Multi<0> >::Method>,
    use<MethodSlot10<Multi<0> >, Multi<0>, MethodSignature10<Multi<0> >::Method>,
    use<MethodSlot39<Multi<8> >, Multi<8>, MethodSignature39<Multi<8> >::Method>,
    use<MethodSlot8<Multi<8> >, Multi<8>, MethodSignature8<Multi<8> >::Method>,
    use<MethodSlot6<Multi<8> >, Multi<8>, MethodSignature6<Multi<8> >::Method>,
    use<MethodSlot45<Multi<0> >, Multi<0>, MethodSignature45<Multi<0> >::Method>,
    use<MethodSlot3<Multi<0> >, Multi<0>, MethodSignature3<Multi<0> >::Method>,
    use<MethodSlot23<Multi<0> >, Multi<0>, MethodSignature23<Multi<0> >::Method>,
    use<MethodSlot36<Multi<104> >, Multi<104>, MethodSignature36<Multi<104> >::Method>,
    use<MethodSlot46<Multi<0> >, Multi<0>, MethodSignature46<Multi<0> >::Method>,
    use<MethodSlot47<Multi<0> >, Multi<0>, MethodSignature47<Multi<0> >::Method>,
    use<MethodSlot48<Multi<0> >, Multi<0>, MethodSignature48<Multi<0> >::Method>,
    use<MethodSlot49<Multi<0> >, Multi<0>, MethodSignature49<Multi<0> >::Method>,
    use<MethodSlot2<Multi<264> >, Multi<264>, MethodSignature2<Multi<264> >::Method>,
    use<MethodSlot6<Multi<264> >, Multi<264>, MethodSignature6<Multi<264> >::Method>,
    use<MethodSlot4<Multi<56> >, Multi<56>, MethodSignature4<Multi<56> >::Method>,
    use<MethodSlot50<Single >, Single, MethodSignature50<Single >::Method>,
    use<MethodSlot10<Multi<264> >, Multi<264>, MethodSignature10<Multi<264> >::Method>,
    use<FunctionSlot51, SignalTarget, FunctionSlot51::Function>,
    use<FunctionSlot52, SignalTarget, FunctionSlot52::Function>,
    use<MethodSlot25<Multi<8> >, Multi<8>, MethodSignature25<Multi<8> >::Method>,
    use<MethodSlot34<Multi<8> >, Multi<8>, MethodSignature34<Multi<8> >::Method>,
    use<MethodSlot24<Multi<8> >, Multi<8>, MethodSignature24<Multi<8> >::Method>,
    use<MethodSlot21<Multi<8> >, Multi<8>, MethodSignature21<Multi<8> >::Method>,
    use<MethodSlot53<Multi<0> >, Multi<0>, MethodSignature53<Multi<0> >::Method>,
    use<MethodSlot54<Multi<0> >, Multi<0>, MethodSignature54<Multi<0> >::Method>,
    use<MethodSlot55<Multi<0> >, Multi<0>, MethodSignature55<Multi<0> >::Method>,
    use<MethodSlot25<Multi<0> >, Multi<0>, MethodSignature25<Multi<0> >::Method>,
    use<MethodSlot56<Multi<0> >, Multi<0>, MethodSignature56<Multi<0> >::Method>,
    use<MethodSlot57<Multi<0> >, Multi<0>, MethodSignature57<Multi<0> >::Method>,
    use<MethodSlot58<Single >, Single, MethodSignature58<Single >::Method>,
    use<MethodSlot59<Single >, Single, MethodSignature59<Single >::Method>,
    use<MethodSlot60<Single >, Single, MethodSignature60<Single >::Method>,
    use<FunctionSlot26, SignalTarget, FunctionSlot26::Function>,
    use<MethodSlot61<Single >, Single, MethodSignature61<Single >::Method>,
    use<MethodSlot2<Multi<44> >, Multi<44>, MethodSignature2<Multi<44> >::Method>,
    use<MethodSlot62<Single >, Single, MethodSignature62<Single >::Method>,
    use<MethodSlot2<Far<128> >, Far<128>, MethodSignature2<Far<128> >::Method>,
    use<MethodSlot28<Far<128> >, Far<128>, MethodSignature28<Far<128> >::Method>,
    use<MethodSlot6<Far<128> >, Far<128>, MethodSignature6<Far<128> >::Method>,
    use<MethodSlot8<Far<128> >, Far<128>, MethodSignature8<Far<128> >::Method>,
    use<MethodSlot10<Multi<352> >, Multi<352>, MethodSignature10<Multi<352> >::Method>,
    use<MethodSlot26<Multi<352> >, Multi<352>, MethodSignature26<Multi<352> >::Method>,
    use<MethodSlot56<Single >, Single, MethodSignature56<Single >::Method>,
    use<MethodSlot2<Multi<352> >, Multi<352>, MethodSignature2<Multi<352> >::Method>,
    use<MethodSlot50<Multi<104> >, Multi<104>, MethodSignature50<Multi<104> >::Method>,
    use<MethodSlot63<Multi<104> >, Multi<104>, MethodSignature63<Multi<104> >::Method>,
    use<FunctionSlot39, SignalTarget, FunctionSlot39::Function>,
    use<MethodSlot28<Multi<8> >, Multi<8>, MethodSignature28<Multi<8> >::Method>,
    use<MethodSlot26<Multi<8> >, Multi<8>, MethodSignature26<Multi<8> >::Method>,
    use<MethodSlot2<Multi<56> >, Multi<56>, MethodSignature2<Multi<56> >::Method>,
    use<MethodSlot4<Multi<264> >, Multi<264>, MethodSignature4<Multi<264> >::Method>,
    use<MethodSlot4<Multi<148> >, Multi<148>, MethodSignature4<Multi<148> >::Method>,
    use<MethodSlot64<Single >, Single, MethodSignature64<Single >::Method>,
    use<FunctionSlot47, SignalTarget, FunctionSlot47::Function>,
    use<MethodSlot2<Multi<88> >, Multi<88>, MethodSignature2<Multi<88> >::Method>,
    use<MethodSlot4<Multi<88> >, Multi<88>, MethodSignature4<Multi<88> >::Method>,
    use<MethodSlot13<Single >, Single, MethodSignature13<Single >::Method>,
    use<MethodSlot6<Multi<48> >, Multi<48>, MethodSignature6<Multi<48> >::Method>,
    use<MethodSlot4<Multi<48> >, Multi<48>, MethodSignature4<Multi<48> >::Method>,
    use<MethodSlot6<Multi<88> >, Multi<88>, MethodSignature6<Multi<88> >::Method>,
    use<MethodSlot8<Multi<88> >, Multi<88>, MethodSignature8<Multi<88> >::Method>,
    use<MethodSlot65<Multi<16> >, Multi<16>, MethodSignature65<Multi<16> >::Method>,
    use<MethodSlot25<Single >, Single, MethodSignature25<Single >::Method>,
    use<MethodSlot65<Single >, Single, MethodSignature65<Single >::Method>,
    use<MethodSlot66<Multi<16> >, Multi<16>, MethodSignature66<Multi<16> >::Method>,
    use<MethodSlot67<Multi<16> >, Multi<16>, MethodSignature67<Multi<16> >::Method>,
    use<MethodSlot24<Single >, Single, MethodSignature24<Single >::Method>,
    use<MethodSlot32<Multi<16> >, Multi<16>, MethodSignature32<Multi<16> >::Method>,
    use<FunctionSlot68, SignalTarget, FunctionSlot68::Function>,
    use<FunctionSlot65, SignalTarget, FunctionSlot65::Function>,
    use<MethodSlot69<Multi<16> >, Multi<16>, MethodSignature69<Multi<16> >::Method>,
    use<MethodSlot70<Multi<16> >, Multi<16>, MethodSignature70<Multi<16> >::Method>,
    use<MethodSlot12<Multi<16> >, Multi<16>, MethodSignature12<Multi<16> >::Method>,
    use<MethodSlot71<Multi<16> >, Multi<16>, MethodSignature71<Multi<16> >::Method>,
    use<MethodSlot72<Multi<16> >, Multi<16>, MethodSignature72<Multi<16> >::Method>,
    use<MethodSlot24<Multi<16> >, Multi<16>, MethodSignature24<Multi<16> >::Method>,
    use<MethodSlot73<Multi<16> >, Multi<16>, MethodSignature73<Multi<16> >::Method>,
    use<MethodSlot5<Multi<16> >, Multi<16>, MethodSignature5<Multi<16> >::Method>,
    use<MethodSlot17<Multi<16> >, Multi<16>, MethodSignature17<Multi<16> >::Method>,
    use<MethodSlot4<Multi<20> >, Multi<20>, MethodSignature4<Multi<20> >::Method>,
    use<MethodSlot72<Multi<20> >, Multi<20>, MethodSignature72<Multi<20> >::Method>,
    use<MethodSlot71<Multi<20> >, Multi<20>, MethodSignature71<Multi<20> >::Method>,
    use<MethodSlot15<Multi<20> >, Multi<20>, MethodSignature15<Multi<20> >::Method>,
    use<MethodSlot12<Multi<20> >, Multi<20>, MethodSignature12<Multi<20> >::Method>,
    use<MethodSlot2<Multi<20> >, Multi<20>, MethodSignature2<Multi<20> >::Method>,
    use<MethodSlot50<Multi<16> >, Multi<16>, MethodSignature50<Multi<16> >::Method>,
    use<MethodSlot74<Multi<16> >, Multi<16>, MethodSignature74<Multi<16> >::Method>,
    use<FunctionSlot75, SignalTarget, FunctionSlot75::Function>,
    use<MethodSlot76<Multi<16> >, Multi<16>, MethodSignature76<Multi<16> >::Method>,
    use<MethodSlot28<Multi<88> >, Multi<88>, MethodSignature28<Multi<88> >::Method>,
    use<MethodSlot42<Multi<88> >, Multi<88>, MethodSignature42<Multi<88> >::Method>,
    use<MethodSlot41<Multi<88> >, Multi<88>, MethodSignature41<Multi<88> >::Method>,
    use<MethodSlot77<Multi<16> >, Multi<16>, MethodSignature77<Multi<16> >::Method>,
    use<MethodSlot56<Multi<16> >, Multi<16>, MethodSignature56<Multi<16> >::Method>,
    use<MethodSlot78<Multi<16> >, Multi<16>, MethodSignature78<Multi<16> >::Method>,
    use<FunctionSlot79, SignalTarget, FunctionSlot79::Function>,
    use<FunctionSlot80, SignalTarget, FunctionSlot80::Function>,
    use<FunctionSlot81, SignalTarget, FunctionSlot81::Function>,
    use<FunctionSlot82, SignalTarget, FunctionSlot82::Function>,
    use<MethodSlot37<Multi<16> >, Multi<16>, MethodSignature37<Multi<16> >::Method>,
    use<MethodSlot81<Multi<16> >, Multi<16>, MethodSignature81<Multi<16> >::Method>,
    use<MethodSlot10<Multi<88> >, Multi<88>, MethodSignature10<Multi<88> >::Method>,
    use<MethodSlot61<Multi<88> >, Multi<88>, MethodSignature61<Multi<88> >::Method>,
    use<MethodSlot12<Multi<88> >, Multi<88>, MethodSignature12<Multi<88> >::Method>,
    use<MethodSlot13<Multi<88> >, Multi<88>, MethodSignature13<Multi<88> >::Method>,
    use<MethodSlot63<Multi<88> >, Multi<88>, MethodSignature63<Multi<88> >::Method>,
    use<FunctionSlot64, SignalTarget, FunctionSlot64::Function>,
    use<MethodSlot12<Multi<0> >, Multi<0>, MethodSignature12<Multi<0> >::Method>,
    use<FunctionSlot22, SignalTarget, FunctionSlot22::Function>,
    use<MethodSlot11<Multi<88> >, Multi<88>, MethodSignature11<Multi<88> >::Method>,
    use<MethodSlot19<Multi<88> >, Multi<88>, MethodSignature19<Multi<88> >::Method>,
    use<MethodSlot1<Multi<88> >, Multi<88>, MethodSignature1<Multi<88> >::Method>,
    use<FunctionSlot41, SignalTarget, FunctionSlot41::Function>,
    use<FunctionSlot83, SignalTarget, FunctionSlot83::Function>,
    use<MethodSlot49<Multi<88> >, Multi<88>, MethodSignature49<Multi<88> >::Method>,
    use<MethodSlot84<Multi<16> >, Multi<16>, MethodSignature84<Multi<16> >::Method>,
    use<MethodSlot85<Multi<16> >, Multi<16>, MethodSignature85<Multi<16> >::Method>,
    use<MethodSlot86<Multi<16> >, Multi<16>, MethodSignature86<Multi<16> >::Method>,
    use<MethodSlot26<Multi<4> >, Multi<4>, MethodSignature26<Multi<4> >::Method>,
    use<MethodSlot26<Multi<484> >, Multi<484>, MethodSignature26<Multi<484> >::Method>,
    use<MethodSlot49<Single >, Single, MethodSignature49<Single >::Method>,
    use<MethodSlot10<Multi<28> >, Multi<28>, MethodSignature10<Multi<28> >::Method>,
    use<MethodSlot87<Multi<16> >, Multi<16>, MethodSignature87<Multi<16> >::Method>,
    use<MethodSlot8<Multi<56> >, Multi<56>, MethodSignature8<Multi<56> >::Method>,
    use<MethodSlot6<Multi<56> >, Multi<56>, MethodSignature6<Multi<56> >::Method>,
    use<MethodSlot63<Single >, Single, MethodSignature63<Single >::Method>,
    use<MethodSlot88<Multi<0> >, Multi<0>, MethodSignature88<Multi<0> >::Method>,
    use<MethodSlot89<Multi<0> >, Multi<0>, MethodSignature89<Multi<0> >::Method>,
    use<FunctionSlot61, SignalTarget, FunctionSlot61::Function>,
    use<FunctionSlot32, SignalTarget, FunctionSlot32::Function>,
    use<FunctionSlot11, SignalTarget, FunctionSlot11::Function>,
    use<FunctionSlot90, SignalTarget, FunctionSlot90::Function>,
    use<FunctionSlot49, SignalTarget, FunctionSlot49::Function>,
    use<FunctionSlot91, SignalTarget, FunctionSlot91::Function>,
    use<FunctionSlot92, SignalTarget, FunctionSlot92::Function>,
    use<MethodSlot3<Multi<88> >, Multi<88>, MethodSignature3<Multi<88> >::Method>,
    use<MethodSlot91<Multi<88> >, Multi<88>, MethodSignature91<Multi<88> >::Method>,
    use<FunctionSlot93, SignalTarget, FunctionSlot93::Function>,
    use<FunctionSlot17, SignalTarget, FunctionSlot17::Function>,
    use<FunctionSlot19, SignalTarget, FunctionSlot19::Function>,
    use<MethodSlot94<Multi<16> >, Multi<16>, MethodSignature94<Multi<16> >::Method>,
    use<MethodSlot61<Multi<16> >, Multi<16>, MethodSignature61<Multi<16> >::Method>,
    use<MethodSlot3<Multi<16> >, Multi<16>, MethodSignature3<Multi<16> >::Method>,
    use<MethodSlot64<Multi<16> >, Multi<16>, MethodSignature64<Multi<16> >::Method>,
    use<MethodSlot46<Multi<16> >, Multi<16>, MethodSignature46<Multi<16> >::Method>,
    use<MethodSlot13<Multi<16> >, Multi<16>, MethodSignature13<Multi<16> >::Method>,
    use<MethodSlot95<Multi<16> >, Multi<16>, MethodSignature95<Multi<16> >::Method>,
    use<MethodSlot22<Multi<16> >, Multi<16>, MethodSignature22<Multi<16> >::Method>,
    use<MethodSlot96<Multi<16> >, Multi<16>, MethodSignature96<Multi<16> >::Method>,
    use<MethodSlot48<Multi<16> >, Multi<16>, MethodSignature48<Multi<16> >::Method>,
    use<MethodSlot97<Multi<16> >, Multi<16>, MethodSignature97<Multi<16> >::Method>,
    use<MethodSlot98<Multi<16> >, Multi<16>, MethodSignature98<Multi<16> >::Method>,
    use<MethodSlot21<Multi<16> >, Multi<16>, MethodSignature21<Multi<16> >::Method>,
    use<MethodSlot25<Multi<16> >, Multi<16>, MethodSignature25<Multi<16> >::Method>,
    use<MethodSlot35<Multi<16> >, Multi<16>, MethodSignature35<Multi<16> >::Method>,
    use<MethodSlot99<Multi<16> >, Multi<16>, MethodSignature99<Multi<16> >::Method>,
    use<MethodSlot57<Multi<16> >, Multi<16>, MethodSignature57<Multi<16> >::Method>,
    use<MethodSlot91<Multi<16> >, Multi<16>, MethodSignature91<Multi<16> >::Method>,
    use<MethodSlot100<Multi<16> >, Multi<16>, MethodSignature100<Multi<16> >::Method>,
    use<MethodSlot92<Multi<16> >, Multi<16>, MethodSignature92<Multi<16> >::Method>,
    use<MethodSlot68<Multi<16> >, Multi<16>, MethodSignature68<Multi<16> >::Method>,
    use<FunctionSlot101, SignalTarget, FunctionSlot101::Function> };
