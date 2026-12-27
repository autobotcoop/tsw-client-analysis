// flags: /GS
// Family of the Flash library: a static function calls a member function through a constant.
#include "two.h"
struct One { int a; }; struct Two { int b; };
struct Both : One, Two { void m0(void* r); void m1(void* r, unsigned c, void* v); void m2(void* r, void* v); };
struct Boxed { int flags, extra; Both* object; };
#define THUNK(name, sig, call) template<int N> struct name { typedef void (Both::*Method) sig; static const Method method; \
    static void func(void* info, void* vm, const Boxed& self, void* result, unsigned count, void* values) \
    { Both* o = self.object; (o->*method) call; } };
THUNK(ThunkR, (void*), (result))
THUNK(ThunkRCV, (void*, unsigned, void*), (result, count, values))
template<> const ThunkR<1>::Method ThunkR<1>::method = &Both::m0;
template<> const ThunkRCV<1>::Method ThunkRCV<1>::method = &Both::m1;
void* volatile k_thunks[] = { (void*)&ThunkR<1>::func, (void*)&ThunkRCV<1>::func };
struct Error { virtual void a(); virtual void raise(int code, const char* text); };
struct Vm { char pad[0x14]; Error* error; }; struct Traits { char pad[0x3c]; Vm* vm; }; struct Thing { char pad[0x10]; Traits* traits; void missing(void*); };
void Thing::missing(void*) { traits->vm->error->raise(2, "missing"); }
void (Thing::* volatile k_missing)(void*) = &Thing::missing;
