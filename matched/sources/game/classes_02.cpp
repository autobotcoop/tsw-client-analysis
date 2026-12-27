// flags: /GS
#include "two.h"
extern int make_number();
// deleting destructors and the thunks of second base classes
struct First { virtual ~First(); int a; }; KEEP First::~First() { g_isink = a; }
struct Second { virtual ~Second() {} int b; };
template<int Size> struct Wide { virtual void wide(); char pad[Size - 4]; };
template<int Size> void Wide<Size>::wide() { g_isink = Size; }
template<int Size> struct Join : Wide<Size>, First { virtual ~Join(); int c; };
template<int Size> KEEP Join<Size>::~Join() { g_isink = c + Size; }
struct Outside { virtual ~Outside(); int a; };
struct Derived : Outside { virtual ~Derived() {} };
struct VBase { virtual void log(int a); virtual ~VBase(); int v; };
KEEP VBase::~VBase() { g_isink = v; } KEEP void VBase::log(int a) { g_isink = a; }
struct VDerived : virtual VBase { virtual void log(int a); virtual ~VDerived(); int w; VDerived(); };
KEEP VDerived::~VDerived() { g_isink = w; } KEEP void VDerived::log(int a) { g_isink = a + w; }
KEEP VDerived::VDerived() { g_isink = 5; }
// classes with their own memory
struct Pool { void put(void* p); void* get(size_t n); }; extern Pool g_pool;
struct Pooled {
    virtual ~Pooled(); int a;
    static void* operator new(size_t n) { return g_pool.get(n); }
    static void operator delete(void* p) { g_pool.put(p); }
};
KEEP Pooled::~Pooled() { g_isink = a; }
struct Heaped {
    virtual ~Heaped(); int a;
    static void* operator new(size_t n) { return g_heap->get(n, 0); }
    static void operator delete(void* p) { g_heap->put(p); }
};
KEEP Heaped::~Heaped() { g_isink = a; }
struct Pooled2 : Pooled { virtual ~Pooled2() {} }; struct Heaped2 : Heaped { virtual ~Heaped2() {} };
template<class T> KEEP void make() { g_pointer = new T; }
void (* volatile k_make[])() = { make<First>, make<Second>, make<Join<8> >, make<Join<0x10> >,
    make<Join<0x18> >, make<Join<0x20> >, make<Join<0xc> >, make<Derived>, make<VDerived>,
    make<Pooled>, make<Heaped>, make<Pooled2>, make<Heaped2> };
// locks and identities that are globals
extern "C" __declspec(dllimport) void __stdcall DeleteCriticalSection(void*);
extern "C" __declspec(dllimport) void __stdcall InitializeCriticalSection(void*);
struct Lock { int data[6]; Lock() { InitializeCriticalSection(data); } ~Lock() { DeleteCriticalSection(data); } };
Lock g_lock;
struct Id { Id() {} }; template<int N> struct Service { static Id id; }; template<int N> Id Service<N>::id;
void* volatile k_ids[] = { &Service<1>::id, &Service<2>::id };
struct Pair { int a, b; }; struct Once { volatile char done; void* lock; void run(void (*f)()); };
Once g_once; Pair g_pair; void fill_pair() { g_pair.a = g_isink; }
struct Typed { Pair type(); };
KEEP Pair Typed::type() { if (!g_once.done) g_once.run(fill_pair); return g_pair; }
Pair (Typed::* volatile k_type)() = &Typed::type;
