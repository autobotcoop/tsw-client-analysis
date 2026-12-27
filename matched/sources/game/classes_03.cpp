// flags: /GS
#include "two.h"
#include <vector>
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
int g_made = make_number(); int g_made_2 = make_number();
std::string g_string; std::string g_string_2("text");
KEEP void use_strings() { g_string += g_string_2; g_isink = g_string.size() + g_made + g_made_2; }
void (* volatile k_strings)() = use_strings;
// destructors that take their object in other ways
void far_text(const std::string& s, void* p); void far_away(void* a, double* d);
struct Text1 { virtual ~Text1(); int a, b; }; KEEP Text1::~Text1() { std::string s("closed"); far_text(s, this); std::string u("again"); far_text(u, &a); }
struct Text2 { virtual ~Text2(); int a, b; std::string c; }; KEEP Text2::~Text2() { std::string s("closed"); far_text(s, this); a = 0; b = 0; }
struct Text3 { virtual ~Text3(); int a, b; std::string c, d; }; KEEP Text3::~Text3() { a = 0; b = g_isink; }
struct Double1 { virtual ~Double1(); int a, b; }; KEEP Double1::~Double1() { double d = a; for (int i = 0; i < b; ++i) { far_away(this, &d); d *= 1.5; } g_isink = (int)d; }
struct Array1 { virtual ~Array1(); First** items; int count; }; KEEP Array1::~Array1() { for (int i = 0; i < count; ++i) delete items[i]; delete[] items; }
struct Array2 { virtual ~Array2(); int f, g; First* one; First* two; }; KEEP Array2::~Array2() { delete one; delete two; g_isink = f; }
struct Array3 : Outside { virtual ~Array3(); First* one; First* two; int n; }; KEEP Array3::~Array3() { if (one) { delete one; one = 0; } if (two) { delete two; two = 0; } n = 0; }
struct Direct : Outside { virtual ~Direct(); int k; }; void free_direct(Direct*); KEEP Direct::~Direct() { g_isink = k; g_pointer = this; }
struct Held1 : Text1 { virtual ~Held1() {} }; struct Held2 : Text2 { virtual ~Held2() {} }; struct Held3 : Array1 { virtual ~Held3() {} };
struct Held4 : Array2 { virtual ~Held4() {} }; struct Held5 : Text3 { virtual ~Held5() {} }; struct Held6 : Double1 { virtual ~Held6() {} };
struct Pooled3 : Pooled { std::string s; virtual ~Pooled3(); }; KEEP Pooled3::~Pooled3() { std::string t("pool"); far_text(t, this); }
struct Heaped3 : Heaped { std::string s; virtual ~Heaped3(); }; KEEP Heaped3::~Heaped3() { std::string t("heap"); far_text(t, this); }
void (* volatile k_make_2[])() = { make<Text1>, make<Text2>, make<Text3>, make<Double1>, make<Array1>, make<Array2>, make<Array3>, make<Direct>,
    make<Held1>, make<Held2>, make<Held3>, make<Held4>, make<Held5>, make<Held6>, make<Pooled3>, make<Heaped3> };
std::vector<int> g_vector; KEEP void use_vector() { int one = g_isink; g_vector.push_back(one); } void (* volatile k_vector)() = use_vector;
