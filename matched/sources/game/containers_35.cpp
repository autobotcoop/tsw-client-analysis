// flags: /GS
#include "two.h"
#include <vector>
#include <map>
#include <set>
#include <list>
#include <deque>
#include <boost/shared_ptr.hpp>
template<int N> struct Pod { int d[N]; }; template<int N> bool operator<(const Pod<N>& a, const Pod<N>& b) { return a.d[0] < b.d[0]; }
struct Vec3 { float x, y, z; Vec3() {} Vec3(const Vec3& o) : x(o.x), y(o.y), z(o.z) {} Vec3& operator=(const Vec3& o) { x = o.x; y = o.y; z = o.z; return *this; } };
struct Id8 { unsigned type, instance; Id8() {} Id8(const Id8& o) : type(o.type), instance(o.instance) {} bool operator<(const Id8& o) const { return type < o.type || (type == o.type && instance < o.instance); } };
struct Thing { virtual ~Thing(); int a; }; typedef boost::shared_ptr<Thing> Shared;
struct Named { std::string name; int id; }; struct Named2 { int id; std::string name; }; struct Texts2 { std::string a, b; };
typedef std::vector<int> Ints; typedef std::vector<std::string> Strings; typedef std::map<int, int> IntMap;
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
typedef Ptr<Target> Counted; bool operator<(const Counted& a, const Counted& b) { return a.p < b.p; }
struct S00 { std::string s;  };
struct S01 { std::string s; int b0;  };
struct S02 { std::string s; int b0; int b1;  };
struct S03 { std::string s; int b0; int b1; int b2;  };
struct S04 { std::string s; int b0; int b1; int b2; int b3;  };
struct S05 { std::string s; int b0; int b1; int b2; int b3; int b4;  };
struct S10 { int a0; std::string s;  };
struct S11 { int a0; std::string s; int b0;  };
struct S12 { int a0; std::string s; int b0; int b1;  };
struct S13 { int a0; std::string s; int b0; int b1; int b2;  };
struct S14 { int a0; std::string s; int b0; int b1; int b2; int b3;  };
struct S15 { int a0; std::string s; int b0; int b1; int b2; int b3; int b4;  };
struct S20 { int a0; int a1; std::string s;  };
struct S21 { int a0; int a1; std::string s; int b0;  };
struct S22 { int a0; int a1; std::string s; int b0; int b1;  };
struct S23 { int a0; int a1; std::string s; int b0; int b1; int b2;  };
struct S24 { int a0; int a1; std::string s; int b0; int b1; int b2; int b3;  };
struct S25 { int a0; int a1; std::string s; int b0; int b1; int b2; int b3; int b4;  };
struct S30 { int a0; int a1; int a2; std::string s;  };
struct S31 { int a0; int a1; int a2; std::string s; int b0;  };
struct S32 { int a0; int a1; int a2; std::string s; int b0; int b1;  };
struct S33 { int a0; int a1; int a2; std::string s; int b0; int b1; int b2;  };
struct S34 { int a0; int a1; int a2; std::string s; int b0; int b1; int b2; int b3;  };
struct S35 { int a0; int a1; int a2; std::string s; int b0; int b1; int b2; int b3; int b4;  };
struct D0 { std::string s, t;  };
struct D1 { std::string s, t; int b0;  };
struct D2 { std::string s, t; int b0; int b1;  };
struct D3 { std::string s, t; int b0; int b1; int b2;  };
struct E1 { int a0; std::string s, t;  };
struct E2 { int a0; int a1; std::string s, t;  };
struct T3 { std::string s, t, u;  };
struct VI { int a; std::vector<int> v;  };
struct SV { std::string s; std::vector<int> v;  };
struct VV { std::vector<int> v, w;  };
struct VJ { std::vector<int> v; int a;  };
struct PI { Ptr<Target> p; int a;  };
struct IP { int a; Ptr<Target> p;  };
struct SP { std::string s; Ptr<Target> p;  };
struct PS { Ptr<Target> p; std::string s;  };
struct PP { Ptr<Target> p, q;  };
struct IB { int a; bool b;  };
struct SB { std::string s; bool b;  };
struct SF { std::string s; float x, y, z;  };
struct ZI { Shared p; int a;  };
struct IZ { int a; Shared p;  };
struct SZ { std::string s; Shared p;  };
struct C1 { int a0; C1() {} C1(const C1& o) : a0(o.a0) {} C1& operator=(const C1& o) { a0 = o.a0; return *this; } bool operator<(const C1& o) const { return a0 < o.a0; } };
struct C2 { int a0, a1; C2() {} C2(const C2& o) : a0(o.a0), a1(o.a1) {} C2& operator=(const C2& o) { a0 = o.a0; a1 = o.a1; return *this; } bool operator<(const C2& o) const { return a0 < o.a0; } };
struct C3 { int a0, a1, a2; C3() {} C3(const C3& o) : a0(o.a0), a1(o.a1), a2(o.a2) {} C3& operator=(const C3& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; return *this; } bool operator<(const C3& o) const { return a0 < o.a0; } };
struct C4 { int a0, a1, a2, a3; C4() {} C4(const C4& o) : a0(o.a0), a1(o.a1), a2(o.a2), a3(o.a3) {} C4& operator=(const C4& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; a3 = o.a3; return *this; } bool operator<(const C4& o) const { return a0 < o.a0; } };
struct C5 { int a0, a1, a2, a3, a4; C5() {} C5(const C5& o) : a0(o.a0), a1(o.a1), a2(o.a2), a3(o.a3), a4(o.a4) {} C5& operator=(const C5& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; a3 = o.a3; a4 = o.a4; return *this; } bool operator<(const C5& o) const { return a0 < o.a0; } };
struct C6 { int a0, a1, a2, a3, a4, a5; C6() {} C6(const C6& o) : a0(o.a0), a1(o.a1), a2(o.a2), a3(o.a3), a4(o.a4), a5(o.a5) {} C6& operator=(const C6& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; a3 = o.a3; a4 = o.a4; a5 = o.a5; return *this; } bool operator<(const C6& o) const { return a0 < o.a0; } };
struct C7 { int a0, a1, a2, a3, a4, a5, a6; C7() {} C7(const C7& o) : a0(o.a0), a1(o.a1), a2(o.a2), a3(o.a3), a4(o.a4), a5(o.a5), a6(o.a6) {} C7& operator=(const C7& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; a3 = o.a3; a4 = o.a4; a5 = o.a5; a6 = o.a6; return *this; } bool operator<(const C7& o) const { return a0 < o.a0; } };
struct C8 { int a0, a1, a2, a3, a4, a5, a6, a7; C8() {} C8(const C8& o) : a0(o.a0), a1(o.a1), a2(o.a2), a3(o.a3), a4(o.a4), a5(o.a5), a6(o.a6), a7(o.a7) {} C8& operator=(const C8& o) { a0 = o.a0; a1 = o.a1; a2 = o.a2; a3 = o.a3; a4 = o.a4; a5 = o.a5; a6 = o.a6; a7 = o.a7; return *this; } bool operator<(const C8& o) const { return a0 < o.a0; } };
template<class T> T& at(int n) { return ((T*)g_pointer)[n]; }

template<class T> KEEP void v_push(int n) { at<std::vector<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void v_reserve(int n) { at<std::vector<T> >(n).reserve(g_isink); }
template<class T> KEEP void v_insert(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.insert(v.begin() + g_isink, at<T>(2)); }
template<class T> KEEP void v_many(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.insert(v.end(), g_isink, at<T>(2)); }
template<class T> KEEP void v_range(int n) { std::vector<T>& v = at<std::vector<T> >(n); std::vector<T>& w = at<std::vector<T> >(n + 1); v.insert(v.end(), w.begin(), w.end()); }
template<class T> KEEP void v_resize(int n) { at<std::vector<T> >(n).resize(g_isink); }
template<class T> KEEP void v_copy(int n) { g_pointer = new std::vector<T>(at<std::vector<T> >(n)); }
template<class T> KEEP void v_assign(int n) { at<std::vector<T> >(n) = at<std::vector<T> >(n + 1); }
template<class T> KEEP void v_erase(int n) { std::vector<T>& v = at<std::vector<T> >(n); v.erase(v.begin() + g_isink); }
template<class T> KEEP void v_clear(int n) { at<std::vector<T> >(n).clear(); }
template<class T> KEEP void v_drop(int n) { delete &at<std::vector<T> >(n); }
#define V(T) v_push<T >, v_reserve<T >, v_insert<T >, v_many<T >, v_range<T >, v_resize<T >, v_copy<T >, v_assign<T >, v_erase<T >, v_clear<T >, v_drop<T >
void (* volatile k_v[])(int) = { v_push<Pod<41> >,
    v_reserve<Pod<41> >,
    v_push<Pod<42> >,
    v_reserve<Pod<42> >,
    v_push<Pod<43> >,
    v_reserve<Pod<43> >,
    v_push<Pod<44> >,
    v_reserve<Pod<44> >,
    v_push<Pod<45> >,
    v_reserve<Pod<45> >,
    v_push<Pod<46> >,
    v_reserve<Pod<46> >,
    v_push<Pod<47> >,
    v_reserve<Pod<47> >,
    v_push<Pod<48> >,
    v_reserve<Pod<48> >,
    v_push<Pod<49> >,
    v_reserve<Pod<49> >,
    v_push<Pod<50> >,
    v_reserve<Pod<50> >,
    v_push<Pod<51> >,
    v_reserve<Pod<51> >,
    v_push<Pod<52> >,
    v_reserve<Pod<52> >,
    v_push<Pod<53> >,
    v_reserve<Pod<53> >,
    v_push<Pod<54> >,
    v_reserve<Pod<54> >,
    v_push<Pod<55> >,
    v_reserve<Pod<55> >,
    v_push<Pod<56> >,
    v_reserve<Pod<56> >,
    v_push<Pod<57> >,
    v_reserve<Pod<57> >,
    v_push<Pod<58> >,
    v_reserve<Pod<58> >,
    v_push<Pod<59> >,
    v_reserve<Pod<59> >,
    v_push<Pod<60> >,
    v_reserve<Pod<60> >,
    v_push<Pod<61> >,
    v_reserve<Pod<61> >,
    v_push<Pod<62> >,
    v_reserve<Pod<62> >,
    v_push<Pod<63> >,
    v_reserve<Pod<63> >,
    v_push<Pod<64> >,
    v_reserve<Pod<64> >,
    v_push<Pod<65> >,
    v_reserve<Pod<65> >,
    v_push<Pod<66> >,
    v_reserve<Pod<66> >,
    v_push<Pod<67> >,
    v_reserve<Pod<67> >,
    v_push<Pod<68> >,
    v_reserve<Pod<68> >,
    v_push<Pod<69> >,
    v_reserve<Pod<69> >,
    v_push<Pod<70> >,
    v_reserve<Pod<70> >,
    v_push<Pod<71> >,
    v_reserve<Pod<71> >,
    v_push<Pod<72> >,
    v_reserve<Pod<72> >,
    v_push<Pod<73> >,
    v_reserve<Pod<73> >,
    v_push<Pod<74> >,
    v_reserve<Pod<74> >,
    v_push<Pod<75> >,
    v_reserve<Pod<75> >,
    v_push<Pod<76> >,
    v_reserve<Pod<76> >,
    v_push<Pod<77> >,
    v_reserve<Pod<77> >,
    v_push<Pod<78> >,
    v_reserve<Pod<78> >,
    v_push<Pod<79> >,
    v_reserve<Pod<79> >,
    v_push<Pod<80> >,
    v_reserve<Pod<80> > };
KEEP void vector_users(int n) { v_push<Pod<41> >(n); v_reserve<Pod<41> >(n); v_push<Pod<42> >(n); v_reserve<Pod<42> >(n); v_push<Pod<43> >(n); v_reserve<Pod<43> >(n); v_push<Pod<44> >(n); v_reserve<Pod<44> >(n); v_push<Pod<45> >(n); v_reserve<Pod<45> >(n); v_push<Pod<46> >(n); v_reserve<Pod<46> >(n); v_push<Pod<47> >(n); v_reserve<Pod<47> >(n); v_push<Pod<48> >(n); v_reserve<Pod<48> >(n); v_push<Pod<49> >(n); v_reserve<Pod<49> >(n); v_push<Pod<50> >(n); v_reserve<Pod<50> >(n); v_push<Pod<51> >(n); v_reserve<Pod<51> >(n); v_push<Pod<52> >(n); v_reserve<Pod<52> >(n); v_push<Pod<53> >(n); v_reserve<Pod<53> >(n); v_push<Pod<54> >(n); v_reserve<Pod<54> >(n); v_push<Pod<55> >(n); v_reserve<Pod<55> >(n); v_push<Pod<56> >(n); v_reserve<Pod<56> >(n); v_push<Pod<57> >(n); v_reserve<Pod<57> >(n); v_push<Pod<58> >(n); v_reserve<Pod<58> >(n); v_push<Pod<59> >(n); v_reserve<Pod<59> >(n); v_push<Pod<60> >(n); v_reserve<Pod<60> >(n); v_push<Pod<61> >(n); v_reserve<Pod<61> >(n); v_push<Pod<62> >(n); v_reserve<Pod<62> >(n); v_push<Pod<63> >(n); v_reserve<Pod<63> >(n); v_push<Pod<64> >(n); v_reserve<Pod<64> >(n); v_push<Pod<65> >(n); v_reserve<Pod<65> >(n); v_push<Pod<66> >(n); v_reserve<Pod<66> >(n); v_push<Pod<67> >(n); v_reserve<Pod<67> >(n); v_push<Pod<68> >(n); v_reserve<Pod<68> >(n); v_push<Pod<69> >(n); v_reserve<Pod<69> >(n); v_push<Pod<70> >(n); v_reserve<Pod<70> >(n); v_push<Pod<71> >(n); v_reserve<Pod<71> >(n); v_push<Pod<72> >(n); v_reserve<Pod<72> >(n); v_push<Pod<73> >(n); v_reserve<Pod<73> >(n); v_push<Pod<74> >(n); v_reserve<Pod<74> >(n); v_push<Pod<75> >(n); v_reserve<Pod<75> >(n); v_push<Pod<76> >(n); v_reserve<Pod<76> >(n); v_push<Pod<77> >(n); v_reserve<Pod<77> >(n); v_push<Pod<78> >(n); v_reserve<Pod<78> >(n); v_push<Pod<79> >(n); v_reserve<Pod<79> >(n); v_push<Pod<80> >(n); v_reserve<Pod<80> >(n); }
