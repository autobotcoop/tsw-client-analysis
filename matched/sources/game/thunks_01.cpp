// flags: /GS x87 plain
// Family of the Flash library: a static function calls a member function through a constant.
#include "two.h"
double not_a_number();
struct Text { char pad[0xc]; int count; void release(); void drop() { if (--count == 0) release(); } };
struct String { Text* p; String(Text* t) : p(t) { ++p->count; } String(const String& o) : p(o.p) { ++p->count; } ~String() { p->drop(); } };
struct Texts { char pad[0xf4]; char* f4; String empty() { return String((Text*)(f4 + 0x20)); } }; struct Vm { char pad[0xc]; Texts* texts; char pad2[0x9c]; bool failed; };
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Value; struct One { int a; }; struct Two { int b; };
struct Both : One, Two {
    void m0(void* r); void m1(void* r, unsigned c, void* v); void n0(double& r); void b0(bool& r);
    void n1(void* r, double a); void b1(void* r, bool a); void s0(String& r); void i0(int& r); void u0(unsigned& r); void i1(void* r, int a); void o1(void* r, Both* a); void v1(void* r, const Value& v);
};
struct Value {
    unsigned flags; int extra;
    union Data { double n; bool b; int k; unsigned u; struct { int lo, hi; } i; Both* object; } data;
    __forceinline void set(double v) { flags = (flags & ~0x1b) | 4; Data d; d.n = v; data.i = d.i; }
    __forceinline void set(bool v) { flags = (flags & ~0x1e) | 1; Data d; d.b = v; data.i = d.i; }
    ~Value() { if ((signed char)kind() > 9) { if ((flags >> 9) & 1) weak(); else strong(); } }
    int kind() const { return flags & 0x1f; } void weak(); void strong(); Both* pointer() const { if ((flags & 0x1f) == 0) return 0; return data.object; }
    Check number(double& out) const; Check whole(int& out) const;
    __forceinline void set(int v) { flags = (flags & ~0x1d) | 2; Data d; d.k = v; data.i = d.i; }
    __forceinline void set(unsigned v) { flags = (flags & ~0x1c) | 3; Data d; d.u = v; data.i = d.i; } bool truth() const; void set(const String& s);
};
struct Self { int flags, extra; Both* object; Vm* vm; };
struct ResultNumber {
    Vm* vm; Value& result; double value;
    ResultNumber(Vm* v, Value& r) : vm(v), result(r), value(not_a_number()) {}
    ~ResultNumber() { if (!vm->failed) result.set(value); }
};
struct ResultTruth {
    Vm* vm; Value& result; bool value;
    ResultTruth(Vm* v, Value& r) : vm(v), result(r), value(false) {}
    ~ResultTruth() { if (!vm->failed) result.set(value); }
};
template<class T> struct ResultWhole {
    Vm* vm; Value& result; T value;
    ResultWhole(Vm* v, Value& r) : vm(v), result(r), value(0) {}
    ~ResultWhole() { if (!vm->failed) result.set(value); }
};
struct ResultBase { Vm* vm; Value& result; ResultBase(Vm* v, Value& r) : vm(v), result(r) {} };
struct ResultText : ResultBase {
    String value;
    ResultText(Vm* v, Value& r) : ResultBase(v, r), value(v->texts->empty()) {}
    ~ResultText() { if (!vm->failed) result.set(value); }
};
template<class T> struct Args { Vm* vm; Value* result; T a; Args(Vm* v, Value* r, const T& t) : vm(v), result(r), a(t) {} };
#define THUNK(name, sig, body) template<int N> struct name { typedef void (Both::*Method) sig; \
    static const Method method; static void func(void* info, Vm* vm, const Self& self, \
    Value& result, unsigned count, const Value* values) { Both* o = self.object; body } };
#define COMMA ,
THUNK(ThunkR, (void*), (o->*method)(&result);)
THUNK(ThunkRCV, (void*, unsigned, void*), (o->*method)(&result, count, (void*)values);)
THUNK(ThunkN, (double&), ResultNumber r(vm, result); (o->*method)(r.value);)
THUNK(ThunkB, (bool&), ResultTruth r(vm, result); (o->*method)(r.value);)
THUNK(ThunkS, (String&), ResultText r(vm, result); (o->*method)(r.value);)
THUNK(ThunkN1, (void*, double), Args<double> g(vm, &result, not_a_number());
    if (count > 0) values[0].number(g.a); if (!vm->failed) (o->*method)(g.result, g.a);)
THUNK(ThunkB1, (void*, bool), Args<bool> g(vm, &result, false); if (count > 0) g.a = values[0].truth();
    if (!g.vm->failed) (o->*method)(g.result, g.a);)
Value __cdecl nothing(Texts* t);
inline const Value& pick(unsigned c, const Value* v, const Value& d) { return c > 0 ? v[0] : d; }
THUNK(ThunkI, (int&), ResultWhole<int> r(vm, result); (o->*method)(r.value);)
THUNK(ThunkU, (unsigned&), ResultWhole<unsigned> r(vm, result); (o->*method)(r.value);)
THUNK(ThunkI1, (void*, int), Args<int> g(vm, &result, 0);
    if (count > 0) values[0].whole(g.a); if (!vm->failed) (o->*method)(g.result, g.a);)
THUNK(ThunkO1, (void*, Both*), Both* a = 0; if (count > 0) a = values[0].pointer(); if (!vm->failed) (o->*method)(&result, a);)
THUNK(ThunkV1, (void*, const Value&), const Value& a = pick(count, values, nothing(vm->texts)); if (!vm->failed) (o->*method)(&result, a);)
#define USE(T, m) template<> const T<1>::Method T<1>::method = &Both::m;
USE(ThunkR, m0) USE(ThunkRCV, m1) USE(ThunkN, n0) USE(ThunkB, b0) USE(ThunkS, s0) USE(ThunkN1, n1) USE(ThunkB1, b1) USE(ThunkO1, o1) USE(ThunkI, i0) USE(ThunkU, u0) USE(ThunkI1, i1) USE(ThunkV1, v1)
void* volatile k_thunks[] = { (void*)&ThunkR<1>::func, (void*)&ThunkRCV<1>::func, (void*)&ThunkN<1>::func,
    (void*)&ThunkB<1>::func, (void*)&ThunkS<1>::func, (void*)&ThunkN1<1>::func, (void*)&ThunkB1<1>::func, (void*)&ThunkO1<1>::func, (void*)&ThunkI<1>::func, (void*)&ThunkU<1>::func, (void*)&ThunkI1<1>::func, (void*)&ThunkV1<1>::func };
struct Error { virtual void a(); virtual void raise(int code, const char* text); };
struct Vm2 { char pad[0x14]; Error* error; }; struct Traits { char pad[0x3c]; Vm2* vm; };
struct Thing { char pad[0x10]; Traits* traits; void missing(void*); };
void Thing::missing(void*) { traits->vm->error->raise(2, "missing"); }
void (Thing::* volatile k_missing)(void*) = &Thing::missing;
// objects made in the memory of the machine
struct Machine { char pad[0x20]; Heap* place; };
inline void* operator new(size_t n, Heap* p) { return p->get(n, 0); }
inline void operator delete(void*, Heap*) {}
template<int Size> struct Made { char pad[Size]; Made(Machine* m); };
template<class T> struct Hold { T* p; Hold(T* q) : p(q) {} };
template<class T> struct Builder { static Hold<T> build(Machine* m) { return Hold<T>(new (m->place) T(m)); } };
#define B(n) (void*)&Builder<Made<n> >::build
void* volatile k_build[] = { B(0x64), B(0x68), B(0x60), B(0x5c), B(0x6c), B(0x70) };
