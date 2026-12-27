// flags: /GS-
// Counted pointers handed on by value from constructor to constructor.
#include "two.h"
#include <vector>
#include <intrin.h>
struct Target; template<class T> struct Ptr; typedef Ptr<Target> Ptr2Target;
struct Target {
    virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual bool s4(); virtual int s5();
    int f4; volatile long count; bool __stdcall last(); bool try_add(); int number() { long c = count; if (c == 0x3baa0c40) c = s5(); return c; }
};
const long OWN = 0x3baa0c40;
void far_away(void* a, double* d);
void FUN_004643f0(const char* t, const char* f, int l, int v);
KEEP bool __stdcall Target::last()
{
#if defined(L1)
    if (g_isink == 3) FUN_004643f0("a", "b", 3, 1); return g_isink != 0;
#elif defined(L2)
    if (g_isink == 3) { FUN_00883070(this); return true; } return false;
#elif defined(L3)
    double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; }
    if (g_isink == 3) FUN_004643f0("a", "b", 3, 1); return d > 2;
#elif defined(L4)
    double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; }
    if (g_isink == 3) { FUN_00883070(this); return true; } return d > 2;
#else
    double d = 1; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; } return d > 2;
#endif
}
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
    template<class U> Ptr(const Ptr<U>& o) { start(o.p); }
    __forceinline void start(T* o) { p = 0; set(o); }
    T* get() const { return p; }
    __forceinline void assign(T* o)
    {
        if (p != o) {
            if (p) { T* old = p; p = 0; FUN_00402890(old); }
            set(o);
        }
    }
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
template<class T> KEEP Ptr<T> self_of(T* t)
{
    Ptr<T> r; if (t) { bool good = t->number() > 0; if (!good) FUN_004643f0("a", "b", 0x7c, 1); r.assign(t); } return r;
}
struct Other : Target { virtual void extra() { g_isink = 1; } }; struct Third : Target { virtual void extra() { g_isink = 2; } };
#define NEED(x) { double need = x; for (int i = 0; i < g_isink; ++i) { far_away(&need, &need); need *= 1.5; } g_isink = (int)need; }
template<class T> struct Ptr2 {
    T* p; ~Ptr2() { if (p) { T* old = p; p = 0; FUN_00402890(old); } }
    Ptr2() : p(0) {} Ptr2(T* o) : p(0) { assign(o); }
    __forceinline void assign(T* o)
    {
        if (p != o) {
            if (p) { T* old = p; p = 0; FUN_00402890(old); }
            if (o) { p = o; if (o->count != OWN) _InterlockedExchangeAdd(&o->count, 1); else o->s3(); }
        }
    }
};
template<class T> KEEP Ptr2<T> cast(const Ptr<Target>& from)
{ Ptr2<T> r; r.assign(dynamic_cast<T*>(from.get())); return r; }
Ptr<Target> g_target; Ptr<Target> g_target_2;
KEEP void use_casts(int n)
{
    NEED(n)
    Ptr2<Other> a = cast<Other>(g_target); Ptr2<Third> b = cast<Third>(g_target_2); g_isink = a.p->f4 + b.p->f4;
    Ptr2<Other> c = cast<Other>(g_target_2); Ptr2<Third> d = cast<Third>(g_target); g_isink = c.p->f4 + d.p->f4;
}
void (* volatile k_casts)(int) = use_casts;
struct Shared {
    Shared() : uses(1) {} virtual ~Shared(); virtual void run() = 0; volatile long uses;
    static void* operator new(size_t n) { return g_heap->get(n, 0); }
    static void operator delete(void* p) { g_heap->put(p); }
};
KEEP Shared::~Shared() { g_isink = uses; }
extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId();
struct Control {
    long uses; volatile long lock; volatile int depth; volatile unsigned long owner; Target* target;
    __forceinline Control(Target* t) { target = t; uses = 1; lock = 0; depth = 0; owner = 0; }
    void* operator new(size_t, void* p) { return p; } void operator delete(void*, void*) {}
    void enter(); void leave() { if (depth == 0) { owner = 0; lock = 0; } else --depth; }
};
KEEP void Control::enter()
{
    unsigned long id = GetCurrentThreadId();
    if (id != owner) { while (_InterlockedExchange(&lock, 1)) _mm_pause(); owner = id; } else ++depth;
}
KEEP bool Target::try_add()
{
    if (count != OWN) {
        long c = count;
        while (c > 0) { long seen = _InterlockedCompareExchange(&count, c + 1, c); if (seen == c) return true; c = count; }
        return false;
    }
    return s4();
}
struct Slot { int f0; Control* volatile control; };
struct Blocks { void* FUN_00887260(int size, int kind); }; extern Blocks g_blocks;
void __stdcall FUN_00417310(Control* c); void __stdcall FUN_004c6d40(Control* c);
KEEP Control* FUN_008c2e70(Slot* t)
{
    Control* c = t->control;
    if (!c) {
        c = new (g_blocks.FUN_00887260(0x14, 0x2800)) Control((Target*)t);
        if (_InterlockedCompareExchange((volatile long*)&t->control, (long)c, 0)) FUN_00417310(c);
        c = t->control;
    }
    FUN_004c6d40(c); return t->control;
}
struct Weak {
    Control* control; Target* target;
    __forceinline void set(Ptr<Target> t) { if (control) FUN_00417310(control); if (t.p) control = FUN_008c2e70((Slot*)t.p); else control = 0; target = t.p; }
    __forceinline Target* hold() const
    {
        Target* got = 0;
        if (control) { control->enter(); if (control->target && target->try_add()) got = target; control->leave(); }
        return got;
    }
    Weak(const Ptr<Target>& t) { if (t.p) control = FUN_008c2e70((Slot*)t.p); else control = 0; target = t.p; }
};
struct Job : Shared {
    std::string name; Weak weak;
    Job(Ptr<Target> t, const std::string& n); virtual ~Job();
};
KEEP Job::Job(Ptr<Target> t, const std::string& n) : name(n), weak(t) {}
KEEP Job::~Job() { g_pointer = weak.control; }
struct NamedJob : Job { NamedJob(Ptr<Target> t); };
KEEP NamedJob::NamedJob(Ptr<Target> t) : Job(t, "some_task_at") {}
struct Lefty { int a; }; struct Righty { int b; };
struct Doer : Lefty, Righty { void act(); }; void Doer::act() { g_isink = b; }
typedef void (Doer::*Act)();
void nothing_to_do() { g_isink = 9; }
// what a task calls
struct Holder {
    union { struct { void* f; int a; } s; double x; Act m; } u; int c; int kind;
    Holder(void* f) { kind = 2; u.s.f = f; c = 0; }
    Holder(Act m) { kind = 0; u.m = m; c = 0; }
};
template<int N> struct MidA : NamedJob { KEEP MidA(Ptr<Target> t) : NamedJob(t) {} virtual void run() { g_isink = N; } };
template<int N> struct EndA : MidA<N> { KEEP EndA(Ptr<Target> t) : MidA<N>(t) {} virtual void run() { g_isink = N + 1; } };
template<int N> struct MidB : Job {
    Holder h; KEEP MidB(Ptr<Target> t, const std::string& n, Act m) : Job(t, n), h(m) {} virtual void run() { g_isink = N; }
};
template<int N> struct EndB : MidB<N> {
    KEEP EndB(Ptr<Target> t, const std::string& n, Act m) : MidB<N>(t, n, m) {} virtual void run() { g_isink = N + 1; }
};
template<int N> struct MidC : Job {
    Holder h; KEEP MidC(Ptr<Target> t, const std::string& n) : Job(t, n), h((void*)&nothing_to_do) {} virtual void run() { g_isink = N; }
};
template<int N> struct EndC : MidC<N> {
    KEEP EndC(Ptr<Target> t, const std::string& n) : MidC<N>(t, n) {} virtual void run() { g_isink = N + 1; }
};
template<int N> struct MidD : Job {
    Holder h; KEEP MidD(Ptr<Target> t, const std::string& n, void* a) : Job(t, n), h(a) {} virtual void run() { g_isink = N; }
};
template<int N> struct EndD : MidD<N> {
    KEEP EndD(Ptr<Target> t, const std::string& n, void* a) : MidD<N>(t, n, a) {} virtual void run() { g_isink = N + 1; }
};
struct Counted { void add(); void release(); };
struct Ref { Shared* p; Ref(Shared* q) : p(q) {} Ref(const Ref& o) : p(o.p) { if (p) ((Counted*)p)->add(); } ~Ref() { if (p) ((Counted*)p)->release(); } };
struct Kept { Shared* p; explicit Kept(Shared* q) { if (q) ((Counted*)q)->add(); p = q; }
    Kept(const Ref& o) { Shared* q = o.p; if (q) ((Counted*)q)->add(); p = q; } Kept(const Kept& o) { if (o.p) ((Counted*)o.p)->add(); p = o.p; }
    ~Kept() { if (p) ((Counted*)p)->release(); } };
template<int N> KEEP Ref start_a(Ptr<Target> t) { return Ref(new EndA<N>(t)); }
template<int N> KEEP Ref start_b(Ptr<Target> t, const std::string& n, Act m) { return Ref(new EndB<N>(t, n, m)); }
template<int N> KEEP Ref start_c(Ptr<Target> t, const std::string& n) { return Ref(new EndC<N>(t, n)); }
template<int N> KEEP Ref start_d(Ptr<Target> t, const std::string& n, void* a) { return Ref(new EndD<N>(t, n, a)); }
Act volatile g_act = &Doer::act;
template<int N> KEEP void use_jobs(int n)
{
    NEED(n)
    std::string s("k"), r("m"); Ptr<Target> t; t.set((Target*)g_pointer);
    g_pointer = start_a<N>(t).p; g_pointer = start_a<N>(t).p;
    g_pointer = start_b<N>(t, s, g_act).p; g_pointer = start_b<N>(t, r, &Doer::act).p;
    g_pointer = start_c<N>(t, s).p; g_pointer = start_c<N>(t, r).p;
    g_pointer = start_d<N>(t, s, g_pointer).p; g_pointer = start_d<N>(t, r, 0).p;
}
void (* volatile k_jobs[])(int) = { use_jobs<1>, use_jobs<3> };
#ifdef MANY
template<int N> KEEP void task_a() { g_isink = N; }
#endif
struct Given { int a; }; Given* g_given;
struct Now { Given* old; Now(Given* g) : old(g_given) { g_given = g; } ~Now() { g_given = old; } };
struct Strong { Target* p; Strong(Target* t) : p(t) {} ~Strong() { if (p) FUN_00402890(p); } };
template<class T, int N> struct Deed { int empty; KEEP void operator()(T* self, Given* g) { g_pointer = new int[3]; Strong held(self->weak.hold()); g_pointer = held.p; g_isink = g->a + N; } };
template<int N> struct Runner : Job {
    Runner(Ptr<Target> t, const std::string& n) : Job(t, n) {}
    virtual void run() { g_isink = N; }
    virtual void call(Given* g) { Now now(g); Strong strong(weak.hold()); Deed<Runner, N> act; act(this, g); }
};
template<int N> KEEP void use_runner(int n) { Ptr<Target> t; t.set((Target*)g_pointer); g_pointer = new Runner<N>(t, std::string("r")); }
void (* volatile k_runners[])(int) = { use_runner<1>, use_runner<2> };
void far_plain(void* p);
struct List { int a[6]; KEEP void push(Kept k) { if (g_pointer) { far_plain(k.p); far_plain((void*)a[0]); far_plain((void*)a[2]); g_isink = a[1]; } } };
void __stdcall far_run(void* owner, int now);
struct Names : std::vector<Kept> { __forceinline void note(const Kept& k) { push_back(k); } };
struct Owner : Target {
    char pad[0x40 - 12]; List second; List tasks; char pad3[0x98 - 0x70]; Shared* current; Names names; Names other;
    template<int M> KEEP void add_act(const std::string& n, Act m) { Kept k(start_b<M>(self_of(this), n, m)); names.note(k); tasks.push(k); }
    template<int M> KEEP void add_plain(const std::string& n)
    { Kept k(start_c<M>(self_of(this), n)); other.note(k); ((Job*)k.p)->weak.set(self_of(this)); second.push(k); }
    void begin(const Kept& k) { if (current) ((Counted*)current)->release(); current = k.p; far_run(this, 1); }
    template<int M> KEEP void start_now() { begin(Kept(new EndA<M>(self_of(this)))); }
};
template<int M> KEEP void use_owner(int n)
{
    NEED(n) std::string s("o"), r("p"); Owner* o = (Owner*)g_pointer; Owner* q = (Owner*)g_pointer;
    o->add_act<M>(s, g_act); q->add_act<M>(r, &Doer::act); o->add_plain<M>(s); q->add_plain<M>(r); o->start_now<M>(); q->start_now<M>();
}
void (* volatile k_owners[])(int) = { use_owner<1>, use_owner<3>, use_owner<5>, use_owner<7> };
