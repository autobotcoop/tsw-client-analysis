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

template<class K, class T> KEEP void m_index(int n) { at<std::map<K, T> >(n)[at<K>(1)] = at<T>(2); }
template<class K, class T> KEEP void m_insert(int n) { at<std::map<K, T> >(n).insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K, class T> KEEP void m_find(int n) { std::map<K, T>& m = at<std::map<K, T> >(n); g_isink = m.find(at<K>(1)) == m.end(); }
template<class K, class T> KEEP void m_erase(int n) { at<std::map<K, T> >(n).erase(at<K>(1)); }
template<class K, class T> KEEP void m_step(int n) { std::map<K, T>& m = at<std::map<K, T> >(n); m.erase(m.begin()); }
template<class K, class T> KEEP void m_copy(int n) { g_pointer = new std::map<K, T>(at<std::map<K, T> >(n)); }
template<class K, class T> KEEP void m_assign(int n) { at<std::map<K, T> >(n) = at<std::map<K, T> >(n + 1); }
template<class K, class T> KEEP void m_clear(int n) { at<std::map<K, T> >(n).clear(); }
template<class K, class T> KEEP void m_drop(int n) { delete &at<std::map<K, T> >(n); }
template<class K, class T> KEEP void m_new(int) { g_pointer = new std::map<K, T>; }
#define M(K, T) m_index<K, T >, m_insert<K, T >, m_find<K, T >, m_erase<K, T >, m_step<K, T >, m_copy<K, T >, m_assign<K, T >, m_clear<K, T >, m_drop<K, T >, m_new<K, T >
template<class K> KEEP void s_insert(int n) { at<std::set<K> >(n).insert(at<K>(1)); }
template<class K> KEEP void s_erase(int n) { at<std::set<K> >(n).erase(at<K>(1)); }
template<class K> KEEP void s_copy(int n) { g_pointer = new std::set<K>(at<std::set<K> >(n)); }
template<class K> KEEP void s_drop(int n) { delete &at<std::set<K> >(n); }
#define S(K) s_insert<K >, s_erase<K >, s_copy<K >, s_drop<K >
template<class T> KEEP void l_push(int n) { at<std::list<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void l_front(int n) { at<std::list<T> >(n).push_front(at<T>(1)); }
template<class T> KEEP void l_copy(int n) { g_pointer = new std::list<T>(at<std::list<T> >(n)); }
template<class T> KEEP void l_drop(int n) { delete &at<std::list<T> >(n); }
template<class T> KEEP void l_pop(int n) { at<std::list<T> >(n).pop_front(); }
template<class T> KEEP void d_push(int n) { at<std::deque<T> >(n).push_back(at<T>(1)); }
template<class T> KEEP void d_pop(int n) { at<std::deque<T> >(n).pop_front(); }
#define L(T) l_push<T >, l_front<T >, l_copy<T >, l_drop<T >, l_pop<T >, d_push<T >, d_pop<T >
void (* volatile k_m[])(int) = { m_index<std::string, std::map<int, int> >,
    m_insert<std::string, std::map<int, int> >,
    m_find<std::string, std::map<int, int> >,
    m_erase<std::string, std::map<int, int> >,
    m_step<std::string, std::map<int, int> >,
    m_copy<std::string, std::map<int, int> >,
    m_assign<std::string, std::map<int, int> >,
    m_clear<std::string, std::map<int, int> >,
    m_drop<std::string, std::map<int, int> >,
    m_new<std::string, std::map<int, int> >,
    m_index<std::string, std::set<int> >,
    m_insert<std::string, std::set<int> >,
    m_find<std::string, std::set<int> >,
    m_erase<std::string, std::set<int> >,
    m_step<std::string, std::set<int> >,
    m_copy<std::string, std::set<int> >,
    m_assign<std::string, std::set<int> >,
    m_clear<std::string, std::set<int> >,
    m_drop<std::string, std::set<int> >,
    m_new<std::string, std::set<int> >,
    m_index<std::string, std::map<std::string, int> >,
    m_insert<std::string, std::map<std::string, int> >,
    m_find<std::string, std::map<std::string, int> >,
    m_erase<std::string, std::map<std::string, int> >,
    m_step<std::string, std::map<std::string, int> >,
    m_copy<std::string, std::map<std::string, int> >,
    m_assign<std::string, std::map<std::string, int> >,
    m_clear<std::string, std::map<std::string, int> >,
    m_drop<std::string, std::map<std::string, int> >,
    m_new<std::string, std::map<std::string, int> >,
    m_index<std::string, std::set<std::string> >,
    m_insert<std::string, std::set<std::string> >,
    m_find<std::string, std::set<std::string> >,
    m_erase<std::string, std::set<std::string> >,
    m_step<std::string, std::set<std::string> >,
    m_copy<std::string, std::set<std::string> >,
    m_assign<std::string, std::set<std::string> >,
    m_clear<std::string, std::set<std::string> >,
    m_drop<std::string, std::set<std::string> >,
    m_new<std::string, std::set<std::string> >,
    m_index<std::string, std::map<int, Counted> >,
    m_insert<std::string, std::map<int, Counted> >,
    m_find<std::string, std::map<int, Counted> >,
    m_erase<std::string, std::map<int, Counted> >,
    m_step<std::string, std::map<int, Counted> >,
    m_copy<std::string, std::map<int, Counted> >,
    m_assign<std::string, std::map<int, Counted> >,
    m_clear<std::string, std::map<int, Counted> >,
    m_drop<std::string, std::map<int, Counted> >,
    m_new<std::string, std::map<int, Counted> >,
    m_index<std::string, std::list<int> >,
    m_insert<std::string, std::list<int> >,
    m_find<std::string, std::list<int> >,
    m_erase<std::string, std::list<int> >,
    m_step<std::string, std::list<int> >,
    m_copy<std::string, std::list<int> >,
    m_assign<std::string, std::list<int> >,
    m_clear<std::string, std::list<int> >,
    m_drop<std::string, std::list<int> >,
    m_new<std::string, std::list<int> >,
    m_index<std::string, std::vector<std::string> >,
    m_insert<std::string, std::vector<std::string> >,
    m_find<std::string, std::vector<std::string> >,
    m_erase<std::string, std::vector<std::string> >,
    m_step<std::string, std::vector<std::string> >,
    m_copy<std::string, std::vector<std::string> >,
    m_assign<std::string, std::vector<std::string> >,
    m_clear<std::string, std::vector<std::string> >,
    m_drop<std::string, std::vector<std::string> >,
    m_new<std::string, std::vector<std::string> >,
    m_index<std::string, std::vector<Counted> >,
    m_insert<std::string, std::vector<Counted> >,
    m_find<std::string, std::vector<Counted> >,
    m_erase<std::string, std::vector<Counted> >,
    m_step<std::string, std::vector<Counted> >,
    m_copy<std::string, std::vector<Counted> >,
    m_assign<std::string, std::vector<Counted> >,
    m_clear<std::string, std::vector<Counted> >,
    m_drop<std::string, std::vector<Counted> >,
    m_new<std::string, std::vector<Counted> >,
    m_index<std::string, std::map<Id8, int> >,
    m_insert<std::string, std::map<Id8, int> >,
    m_find<std::string, std::map<Id8, int> >,
    m_erase<std::string, std::map<Id8, int> >,
    m_step<std::string, std::map<Id8, int> >,
    m_copy<std::string, std::map<Id8, int> >,
    m_assign<std::string, std::map<Id8, int> >,
    m_clear<std::string, std::map<Id8, int> >,
    m_drop<std::string, std::map<Id8, int> >,
    m_new<std::string, std::map<Id8, int> >,
    m_index<std::string, std::set<Id8> >,
    m_insert<std::string, std::set<Id8> >,
    m_find<std::string, std::set<Id8> >,
    m_erase<std::string, std::set<Id8> >,
    m_step<std::string, std::set<Id8> >,
    m_copy<std::string, std::set<Id8> >,
    m_assign<std::string, std::set<Id8> >,
    m_clear<std::string, std::set<Id8> >,
    m_drop<std::string, std::set<Id8> >,
    m_new<std::string, std::set<Id8> >,
    m_index<std::string, std::map<int, std::string> >,
    m_insert<std::string, std::map<int, std::string> >,
    m_find<std::string, std::map<int, std::string> >,
    m_erase<std::string, std::map<int, std::string> >,
    m_step<std::string, std::map<int, std::string> >,
    m_copy<std::string, std::map<int, std::string> >,
    m_assign<std::string, std::map<int, std::string> >,
    m_clear<std::string, std::map<int, std::string> >,
    m_drop<std::string, std::map<int, std::string> >,
    m_new<std::string, std::map<int, std::string> >,
    m_index<std::string, std::vector<Id8> >,
    m_insert<std::string, std::vector<Id8> >,
    m_find<std::string, std::vector<Id8> >,
    m_erase<std::string, std::vector<Id8> >,
    m_step<std::string, std::vector<Id8> >,
    m_copy<std::string, std::vector<Id8> >,
    m_assign<std::string, std::vector<Id8> >,
    m_clear<std::string, std::vector<Id8> >,
    m_drop<std::string, std::vector<Id8> >,
    m_new<std::string, std::vector<Id8> >,
    m_index<Id8, std::map<int, int> >,
    m_insert<Id8, std::map<int, int> >,
    m_find<Id8, std::map<int, int> >,
    m_erase<Id8, std::map<int, int> >,
    m_step<Id8, std::map<int, int> >,
    m_copy<Id8, std::map<int, int> >,
    m_assign<Id8, std::map<int, int> >,
    m_clear<Id8, std::map<int, int> >,
    m_drop<Id8, std::map<int, int> >,
    m_new<Id8, std::map<int, int> >,
    m_index<Id8, std::set<int> >,
    m_insert<Id8, std::set<int> >,
    m_find<Id8, std::set<int> >,
    m_erase<Id8, std::set<int> >,
    m_step<Id8, std::set<int> >,
    m_copy<Id8, std::set<int> >,
    m_assign<Id8, std::set<int> >,
    m_clear<Id8, std::set<int> >,
    m_drop<Id8, std::set<int> >,
    m_new<Id8, std::set<int> >,
    m_index<Id8, std::map<std::string, int> >,
    m_insert<Id8, std::map<std::string, int> >,
    m_find<Id8, std::map<std::string, int> >,
    m_erase<Id8, std::map<std::string, int> >,
    m_step<Id8, std::map<std::string, int> >,
    m_copy<Id8, std::map<std::string, int> >,
    m_assign<Id8, std::map<std::string, int> >,
    m_clear<Id8, std::map<std::string, int> >,
    m_drop<Id8, std::map<std::string, int> >,
    m_new<Id8, std::map<std::string, int> >,
    m_index<Id8, std::set<std::string> >,
    m_insert<Id8, std::set<std::string> >,
    m_find<Id8, std::set<std::string> >,
    m_erase<Id8, std::set<std::string> >,
    m_step<Id8, std::set<std::string> >,
    m_copy<Id8, std::set<std::string> >,
    m_assign<Id8, std::set<std::string> >,
    m_clear<Id8, std::set<std::string> >,
    m_drop<Id8, std::set<std::string> >,
    m_new<Id8, std::set<std::string> >,
    m_index<Id8, std::map<int, Counted> >,
    m_insert<Id8, std::map<int, Counted> >,
    m_find<Id8, std::map<int, Counted> >,
    m_erase<Id8, std::map<int, Counted> >,
    m_step<Id8, std::map<int, Counted> >,
    m_copy<Id8, std::map<int, Counted> >,
    m_assign<Id8, std::map<int, Counted> >,
    m_clear<Id8, std::map<int, Counted> >,
    m_drop<Id8, std::map<int, Counted> >,
    m_new<Id8, std::map<int, Counted> >,
    m_index<Id8, std::list<int> >,
    m_insert<Id8, std::list<int> >,
    m_find<Id8, std::list<int> >,
    m_erase<Id8, std::list<int> >,
    m_step<Id8, std::list<int> >,
    m_copy<Id8, std::list<int> >,
    m_assign<Id8, std::list<int> >,
    m_clear<Id8, std::list<int> >,
    m_drop<Id8, std::list<int> >,
    m_new<Id8, std::list<int> >,
    m_index<Id8, std::vector<std::string> >,
    m_insert<Id8, std::vector<std::string> >,
    m_find<Id8, std::vector<std::string> >,
    m_erase<Id8, std::vector<std::string> >,
    m_step<Id8, std::vector<std::string> >,
    m_copy<Id8, std::vector<std::string> >,
    m_assign<Id8, std::vector<std::string> >,
    m_clear<Id8, std::vector<std::string> >,
    m_drop<Id8, std::vector<std::string> >,
    m_new<Id8, std::vector<std::string> >,
    m_index<Id8, std::vector<Counted> >,
    m_insert<Id8, std::vector<Counted> >,
    m_find<Id8, std::vector<Counted> >,
    m_erase<Id8, std::vector<Counted> >,
    m_step<Id8, std::vector<Counted> >,
    m_copy<Id8, std::vector<Counted> >,
    m_assign<Id8, std::vector<Counted> >,
    m_clear<Id8, std::vector<Counted> >,
    m_drop<Id8, std::vector<Counted> >,
    m_new<Id8, std::vector<Counted> >,
    m_index<Id8, std::map<Id8, int> >,
    m_insert<Id8, std::map<Id8, int> >,
    m_find<Id8, std::map<Id8, int> >,
    m_erase<Id8, std::map<Id8, int> >,
    m_step<Id8, std::map<Id8, int> >,
    m_copy<Id8, std::map<Id8, int> >,
    m_assign<Id8, std::map<Id8, int> >,
    m_clear<Id8, std::map<Id8, int> >,
    m_drop<Id8, std::map<Id8, int> >,
    m_new<Id8, std::map<Id8, int> >,
    m_index<Id8, std::set<Id8> >,
    m_insert<Id8, std::set<Id8> >,
    m_find<Id8, std::set<Id8> >,
    m_erase<Id8, std::set<Id8> >,
    m_step<Id8, std::set<Id8> >,
    m_copy<Id8, std::set<Id8> >,
    m_assign<Id8, std::set<Id8> >,
    m_clear<Id8, std::set<Id8> >,
    m_drop<Id8, std::set<Id8> >,
    m_new<Id8, std::set<Id8> >,
    m_index<Id8, std::map<int, std::string> >,
    m_insert<Id8, std::map<int, std::string> >,
    m_find<Id8, std::map<int, std::string> >,
    m_erase<Id8, std::map<int, std::string> >,
    m_step<Id8, std::map<int, std::string> >,
    m_copy<Id8, std::map<int, std::string> >,
    m_assign<Id8, std::map<int, std::string> >,
    m_clear<Id8, std::map<int, std::string> >,
    m_drop<Id8, std::map<int, std::string> >,
    m_new<Id8, std::map<int, std::string> >,
    m_index<Id8, std::vector<Id8> >,
    m_insert<Id8, std::vector<Id8> >,
    m_find<Id8, std::vector<Id8> >,
    m_erase<Id8, std::vector<Id8> >,
    m_step<Id8, std::vector<Id8> >,
    m_copy<Id8, std::vector<Id8> >,
    m_assign<Id8, std::vector<Id8> >,
    m_clear<Id8, std::vector<Id8> >,
    m_drop<Id8, std::vector<Id8> >,
    m_new<Id8, std::vector<Id8> > };
KEEP void vector_users(int n) { m_index<std::string, std::map<int, int> >(n); m_insert<std::string, std::map<int, int> >(n); m_find<std::string, std::map<int, int> >(n); m_erase<std::string, std::map<int, int> >(n); m_step<std::string, std::map<int, int> >(n); m_copy<std::string, std::map<int, int> >(n); m_assign<std::string, std::map<int, int> >(n); m_clear<std::string, std::map<int, int> >(n); m_drop<std::string, std::map<int, int> >(n); m_new<std::string, std::map<int, int> >(n); m_index<std::string, std::set<int> >(n); m_insert<std::string, std::set<int> >(n); m_find<std::string, std::set<int> >(n); m_erase<std::string, std::set<int> >(n); m_step<std::string, std::set<int> >(n); m_copy<std::string, std::set<int> >(n); m_assign<std::string, std::set<int> >(n); m_clear<std::string, std::set<int> >(n); m_drop<std::string, std::set<int> >(n); m_new<std::string, std::set<int> >(n); m_index<std::string, std::map<std::string, int> >(n); m_insert<std::string, std::map<std::string, int> >(n); m_find<std::string, std::map<std::string, int> >(n); m_erase<std::string, std::map<std::string, int> >(n); m_step<std::string, std::map<std::string, int> >(n); m_copy<std::string, std::map<std::string, int> >(n); m_assign<std::string, std::map<std::string, int> >(n); m_clear<std::string, std::map<std::string, int> >(n); m_drop<std::string, std::map<std::string, int> >(n); m_new<std::string, std::map<std::string, int> >(n); m_index<std::string, std::set<std::string> >(n); m_insert<std::string, std::set<std::string> >(n); m_find<std::string, std::set<std::string> >(n); m_erase<std::string, std::set<std::string> >(n); m_step<std::string, std::set<std::string> >(n); m_copy<std::string, std::set<std::string> >(n); m_assign<std::string, std::set<std::string> >(n); m_clear<std::string, std::set<std::string> >(n); m_drop<std::string, std::set<std::string> >(n); m_new<std::string, std::set<std::string> >(n); m_index<std::string, std::map<int, Counted> >(n); m_insert<std::string, std::map<int, Counted> >(n); m_find<std::string, std::map<int, Counted> >(n); m_erase<std::string, std::map<int, Counted> >(n); m_step<std::string, std::map<int, Counted> >(n); m_copy<std::string, std::map<int, Counted> >(n); m_assign<std::string, std::map<int, Counted> >(n); m_clear<std::string, std::map<int, Counted> >(n); m_drop<std::string, std::map<int, Counted> >(n); m_new<std::string, std::map<int, Counted> >(n); m_index<std::string, std::list<int> >(n); m_insert<std::string, std::list<int> >(n); m_find<std::string, std::list<int> >(n); m_erase<std::string, std::list<int> >(n); m_step<std::string, std::list<int> >(n); m_copy<std::string, std::list<int> >(n); m_assign<std::string, std::list<int> >(n); m_clear<std::string, std::list<int> >(n); m_drop<std::string, std::list<int> >(n); m_new<std::string, std::list<int> >(n); m_index<std::string, std::vector<std::string> >(n); m_insert<std::string, std::vector<std::string> >(n); m_find<std::string, std::vector<std::string> >(n); m_erase<std::string, std::vector<std::string> >(n); m_step<std::string, std::vector<std::string> >(n); m_copy<std::string, std::vector<std::string> >(n); m_assign<std::string, std::vector<std::string> >(n); m_clear<std::string, std::vector<std::string> >(n); m_drop<std::string, std::vector<std::string> >(n); m_new<std::string, std::vector<std::string> >(n); m_index<std::string, std::vector<Counted> >(n); m_insert<std::string, std::vector<Counted> >(n); m_find<std::string, std::vector<Counted> >(n); m_erase<std::string, std::vector<Counted> >(n); m_step<std::string, std::vector<Counted> >(n); m_copy<std::string, std::vector<Counted> >(n); m_assign<std::string, std::vector<Counted> >(n); m_clear<std::string, std::vector<Counted> >(n); m_drop<std::string, std::vector<Counted> >(n); m_new<std::string, std::vector<Counted> >(n); m_index<std::string, std::map<Id8, int> >(n); m_insert<std::string, std::map<Id8, int> >(n); m_find<std::string, std::map<Id8, int> >(n); m_erase<std::string, std::map<Id8, int> >(n); m_step<std::string, std::map<Id8, int> >(n); m_copy<std::string, std::map<Id8, int> >(n); m_assign<std::string, std::map<Id8, int> >(n); m_clear<std::string, std::map<Id8, int> >(n); m_drop<std::string, std::map<Id8, int> >(n); m_new<std::string, std::map<Id8, int> >(n); m_index<std::string, std::set<Id8> >(n); m_insert<std::string, std::set<Id8> >(n); m_find<std::string, std::set<Id8> >(n); m_erase<std::string, std::set<Id8> >(n); m_step<std::string, std::set<Id8> >(n); m_copy<std::string, std::set<Id8> >(n); m_assign<std::string, std::set<Id8> >(n); m_clear<std::string, std::set<Id8> >(n); m_drop<std::string, std::set<Id8> >(n); m_new<std::string, std::set<Id8> >(n); m_index<std::string, std::map<int, std::string> >(n); m_insert<std::string, std::map<int, std::string> >(n); m_find<std::string, std::map<int, std::string> >(n); m_erase<std::string, std::map<int, std::string> >(n); m_step<std::string, std::map<int, std::string> >(n); m_copy<std::string, std::map<int, std::string> >(n); m_assign<std::string, std::map<int, std::string> >(n); m_clear<std::string, std::map<int, std::string> >(n); m_drop<std::string, std::map<int, std::string> >(n); m_new<std::string, std::map<int, std::string> >(n); m_index<std::string, std::vector<Id8> >(n); m_insert<std::string, std::vector<Id8> >(n); m_find<std::string, std::vector<Id8> >(n); m_erase<std::string, std::vector<Id8> >(n); m_step<std::string, std::vector<Id8> >(n); m_copy<std::string, std::vector<Id8> >(n); m_assign<std::string, std::vector<Id8> >(n); m_clear<std::string, std::vector<Id8> >(n); m_drop<std::string, std::vector<Id8> >(n); m_new<std::string, std::vector<Id8> >(n); m_index<Id8, std::map<int, int> >(n); m_insert<Id8, std::map<int, int> >(n); m_find<Id8, std::map<int, int> >(n); m_erase<Id8, std::map<int, int> >(n); m_step<Id8, std::map<int, int> >(n); m_copy<Id8, std::map<int, int> >(n); m_assign<Id8, std::map<int, int> >(n); m_clear<Id8, std::map<int, int> >(n); m_drop<Id8, std::map<int, int> >(n); m_new<Id8, std::map<int, int> >(n); m_index<Id8, std::set<int> >(n); m_insert<Id8, std::set<int> >(n); m_find<Id8, std::set<int> >(n); m_erase<Id8, std::set<int> >(n); m_step<Id8, std::set<int> >(n); m_copy<Id8, std::set<int> >(n); m_assign<Id8, std::set<int> >(n); m_clear<Id8, std::set<int> >(n); m_drop<Id8, std::set<int> >(n); m_new<Id8, std::set<int> >(n); m_index<Id8, std::map<std::string, int> >(n); m_insert<Id8, std::map<std::string, int> >(n); m_find<Id8, std::map<std::string, int> >(n); m_erase<Id8, std::map<std::string, int> >(n); m_step<Id8, std::map<std::string, int> >(n); m_copy<Id8, std::map<std::string, int> >(n); m_assign<Id8, std::map<std::string, int> >(n); m_clear<Id8, std::map<std::string, int> >(n); m_drop<Id8, std::map<std::string, int> >(n); m_new<Id8, std::map<std::string, int> >(n); m_index<Id8, std::set<std::string> >(n); m_insert<Id8, std::set<std::string> >(n); m_find<Id8, std::set<std::string> >(n); m_erase<Id8, std::set<std::string> >(n); m_step<Id8, std::set<std::string> >(n); m_copy<Id8, std::set<std::string> >(n); m_assign<Id8, std::set<std::string> >(n); m_clear<Id8, std::set<std::string> >(n); m_drop<Id8, std::set<std::string> >(n); m_new<Id8, std::set<std::string> >(n); m_index<Id8, std::map<int, Counted> >(n); m_insert<Id8, std::map<int, Counted> >(n); m_find<Id8, std::map<int, Counted> >(n); m_erase<Id8, std::map<int, Counted> >(n); m_step<Id8, std::map<int, Counted> >(n); m_copy<Id8, std::map<int, Counted> >(n); m_assign<Id8, std::map<int, Counted> >(n); m_clear<Id8, std::map<int, Counted> >(n); m_drop<Id8, std::map<int, Counted> >(n); m_new<Id8, std::map<int, Counted> >(n); m_index<Id8, std::list<int> >(n); m_insert<Id8, std::list<int> >(n); m_find<Id8, std::list<int> >(n); m_erase<Id8, std::list<int> >(n); m_step<Id8, std::list<int> >(n); m_copy<Id8, std::list<int> >(n); m_assign<Id8, std::list<int> >(n); m_clear<Id8, std::list<int> >(n); m_drop<Id8, std::list<int> >(n); m_new<Id8, std::list<int> >(n); m_index<Id8, std::vector<std::string> >(n); m_insert<Id8, std::vector<std::string> >(n); m_find<Id8, std::vector<std::string> >(n); m_erase<Id8, std::vector<std::string> >(n); m_step<Id8, std::vector<std::string> >(n); m_copy<Id8, std::vector<std::string> >(n); m_assign<Id8, std::vector<std::string> >(n); m_clear<Id8, std::vector<std::string> >(n); m_drop<Id8, std::vector<std::string> >(n); m_new<Id8, std::vector<std::string> >(n); m_index<Id8, std::vector<Counted> >(n); m_insert<Id8, std::vector<Counted> >(n); m_find<Id8, std::vector<Counted> >(n); m_erase<Id8, std::vector<Counted> >(n); m_step<Id8, std::vector<Counted> >(n); m_copy<Id8, std::vector<Counted> >(n); m_assign<Id8, std::vector<Counted> >(n); m_clear<Id8, std::vector<Counted> >(n); m_drop<Id8, std::vector<Counted> >(n); m_new<Id8, std::vector<Counted> >(n); m_index<Id8, std::map<Id8, int> >(n); m_insert<Id8, std::map<Id8, int> >(n); m_find<Id8, std::map<Id8, int> >(n); m_erase<Id8, std::map<Id8, int> >(n); m_step<Id8, std::map<Id8, int> >(n); m_copy<Id8, std::map<Id8, int> >(n); m_assign<Id8, std::map<Id8, int> >(n); m_clear<Id8, std::map<Id8, int> >(n); m_drop<Id8, std::map<Id8, int> >(n); m_new<Id8, std::map<Id8, int> >(n); m_index<Id8, std::set<Id8> >(n); m_insert<Id8, std::set<Id8> >(n); m_find<Id8, std::set<Id8> >(n); m_erase<Id8, std::set<Id8> >(n); m_step<Id8, std::set<Id8> >(n); m_copy<Id8, std::set<Id8> >(n); m_assign<Id8, std::set<Id8> >(n); m_clear<Id8, std::set<Id8> >(n); m_drop<Id8, std::set<Id8> >(n); m_new<Id8, std::set<Id8> >(n); m_index<Id8, std::map<int, std::string> >(n); m_insert<Id8, std::map<int, std::string> >(n); m_find<Id8, std::map<int, std::string> >(n); m_erase<Id8, std::map<int, std::string> >(n); m_step<Id8, std::map<int, std::string> >(n); m_copy<Id8, std::map<int, std::string> >(n); m_assign<Id8, std::map<int, std::string> >(n); m_clear<Id8, std::map<int, std::string> >(n); m_drop<Id8, std::map<int, std::string> >(n); m_new<Id8, std::map<int, std::string> >(n); m_index<Id8, std::vector<Id8> >(n); m_insert<Id8, std::vector<Id8> >(n); m_find<Id8, std::vector<Id8> >(n); m_erase<Id8, std::vector<Id8> >(n); m_step<Id8, std::vector<Id8> >(n); m_copy<Id8, std::vector<Id8> >(n); m_assign<Id8, std::vector<Id8> >(n); m_clear<Id8, std::vector<Id8> >(n); m_drop<Id8, std::vector<Id8> >(n); m_new<Id8, std::vector<Id8> >(n); }
