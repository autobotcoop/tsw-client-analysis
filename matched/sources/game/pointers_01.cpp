// flags: /GS
// Counted pointers handed on by value from constructor to constructor.
#include "two.h"
#include <intrin.h>
struct Target {
    virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3();
    int f4; volatile long count; bool __stdcall last();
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
struct Other : Target { virtual void extra() { g_isink = 1; } }; struct Third : Target { virtual void extra() { g_isink = 2; } };
template<class T> struct Ptr2 {
    T* p; ~Ptr2() { if (p) { T* old = p; p = 0; FUN_00402890(old); } }
    Ptr2() : p(0) {}
    __forceinline void assign(T* o)
    {
        if (p != o) {
            if (p) { T* old = p; p = 0; FUN_00402890(old); }
            if (o) { p = o; if (o->count != OWN) _InterlockedExchangeAdd(&o->count, 1); else o->s3(); }
        }
    }
};
template<class T> KEEP Ptr2<T> cast(const Ptr<Target>& from) { Ptr2<T> r; r.assign(dynamic_cast<T*>(from.p)); return r; }
Ptr<Target> g_target; Ptr<Target> g_target_2;
KEEP void use_casts(int n)
{
    Ptr2<Other> a = cast<Other>(g_target); Ptr2<Third> b = cast<Third>(g_target_2); g_isink = a.p->f4 + b.p->f4;
    Ptr2<Other> c = cast<Other>(g_target_2); Ptr2<Third> d = cast<Third>(g_target); g_isink = c.p->f4 + d.p->f4;
}
void (* volatile k_casts)(int) = use_casts;
struct Shared {
    virtual ~Shared(); long uses;
    static void* operator new(size_t n) { return g_heap->get(n, 0); }
    static void operator delete(void* p) { g_heap->put(p); }
};
KEEP Shared::~Shared() { g_isink = uses; }
struct Job : Shared {
    std::string name; int f24; Target* f28; int f2c;
    Job(Ptr<Target> t, const std::string& n); virtual ~Job();
};
KEEP Job::Job(Ptr<Target> t, const std::string& n) : name(n) { uses = 1; f28 = t.p; t.p = 0; }
KEEP Job::~Job() { g_isink = f24; }
struct NamedJob : Job { NamedJob(Ptr<Target> t); };
KEEP NamedJob::NamedJob(Ptr<Target> t) : Job(t, "somewhere") {}
template<int N> struct MidA : NamedJob {
    KEEP MidA(Ptr<Target> t) : NamedJob(t) {}
    virtual void run() { g_isink = N; }
};
template<int N> struct EndA : MidA<N> {
    KEEP EndA(Ptr<Target> t) : MidA<N>(t) {}
    virtual void run() { g_isink = N + 1; }
};
template<int N> struct MidB : Job {
    void* f30; int f34; int f38; int f3c;
    KEEP MidB(Ptr<Target> t, const std::string& n, void* a, int b) : Job(t, n), f30(a), f34(b), f38(0), f3c(0) {}
    virtual void run() { g_isink = N; }
};
template<int N> struct EndB : MidB<N> {
    KEEP EndB(Ptr<Target> t, const std::string& n, void* a, int b) : MidB<N>(t, n, a, b) {}
    virtual void run() { g_isink = N + 1; }
};
struct Ref { Shared* p; Ref(Shared* q) : p(q) {} Ref(const Ref& o) : p(o.p) {} };
template<int N> KEEP Ref start_a(Ptr<Target> t) { return Ref(new EndA<N>(t)); }
template<int N> KEEP Ref start_b(Ptr<Target> t, const std::string& n, void* a, int b) { return Ref(new EndB<N>(t, n, a, b)); }
template<int N> KEEP void use_a(int n)
{
    Ptr<Target> t; t.set((Target*)g_pointer);
    g_pointer = start_a<N>(t).p; g_pointer = start_a<N>(t).p;
}
template<int N> KEEP void use_b(int n)
{
    std::string s("k"); Ptr<Target> t; t.set((Target*)g_pointer);
    g_pointer = start_b<N>(t, s, g_pointer, n).p; g_pointer = start_b<N>(t, s, 0, g_isink).p;
}
void (* volatile k_jobs[])(int) = { use_a<1>, use_a<3>, use_b<1>, use_b<3> };
