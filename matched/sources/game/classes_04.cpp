// flags: /GS
#include "two.h"
extern int make_number();
// deleting destructors and the thunks of second base classes
struct First { virtual ~First(); int a; }; KEEP First::~First() { g_isink = a; }
struct Second { virtual ~Second() {} int b; };
template<int Size> struct Wide { virtual void wide(); char pad[Size - 4]; }; template<int Size> void Wide<Size>::wide() { g_isink = Size; }
template<int Size> struct Join : Wide<Size>, First { virtual ~Join(); int c; };
template<int Size> KEEP Join<Size>::~Join() { g_isink = c + Size; }
struct Outside { virtual ~Outside(); int a; };
struct Derived : Outside { virtual ~Derived() {} };
struct VBase { virtual ~VBase(); int v; }; KEEP VBase::~VBase() { g_isink = v; }
struct VDerived : virtual VBase { virtual ~VDerived(); int w; VDerived(); }; KEEP VDerived::~VDerived() { g_isink = w; }
KEEP VDerived::VDerived() { g_isink = 5; }
template<class T> KEEP void make() { g_pointer = new T; }
void (* volatile k_make[])() = { make<First>, make<Second>, make<Join<8> >, make<Join<0x10> >, make<Join<0x18> >, make<Join<0x20> >,
    make<Join<0xc> >, make<Derived>, make<VDerived> };
int g_made = make_number(); int g_made_2 = make_number();
std::string g_string; std::string g_string_2("text");
KEEP void use_strings() { g_string += g_string_2; g_isink = g_string.size() + g_made + g_made_2; }
void (* volatile k_strings)() = use_strings;
