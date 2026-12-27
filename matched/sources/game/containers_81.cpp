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
struct S06 { std::string s; int b0; int b1; int b2; int b3; int b4; int b5;  };
struct S07 { std::string s; int b0; int b1; int b2; int b3; int b4; int b5; int b6;  };
struct S08 { std::string s; int b0; int b1; int b2; int b3; int b4; int b5; int b6; int b7;  };
struct S16 { int a0; std::string s; int b0; int b1; int b2; int b3; int b4; int b5;  };
struct S17 { int a0; std::string s; int b0; int b1; int b2; int b3; int b4; int b5; int b6;  };
struct S18 { int a0; std::string s; int b0; int b1; int b2; int b3; int b4; int b5; int b6; int b7;  };
struct S26 { int a0; int a1; std::string s; int b0; int b1; int b2; int b3; int b4; int b5;  };
struct S27 { int a0; int a1; std::string s; int b0; int b1; int b2; int b3; int b4; int b5; int b6;  };
struct S36 { int a0; int a1; int a2; std::string s; int b0; int b1; int b2; int b3; int b4; int b5;  };
struct S40 { int a0; int a1; int a2; int a3; std::string s;  };
struct S41 { int a0; int a1; int a2; int a3; std::string s; int b0;  };
struct S42 { int a0; int a1; int a2; int a3; std::string s; int b0; int b1;  };
struct S43 { int a0; int a1; int a2; int a3; std::string s; int b0; int b1; int b2;  };
struct S44 { int a0; int a1; int a2; int a3; std::string s; int b0; int b1; int b2; int b3;  };
struct S45 { int a0; int a1; int a2; int a3; std::string s; int b0; int b1; int b2; int b3; int b4;  };
struct S50 { int a0; int a1; int a2; int a3; int a4; std::string s;  };
struct S51 { int a0; int a1; int a2; int a3; int a4; std::string s; int b0;  };
struct S52 { int a0; int a1; int a2; int a3; int a4; std::string s; int b0; int b1;  };
struct S53 { int a0; int a1; int a2; int a3; int a4; std::string s; int b0; int b1; int b2;  };
struct S54 { int a0; int a1; int a2; int a3; int a4; std::string s; int b0; int b1; int b2; int b3;  };
struct S60 { int a0; int a1; int a2; int a3; int a4; int a5; std::string s;  };
struct S61 { int a0; int a1; int a2; int a3; int a4; int a5; std::string s; int b0;  };
struct S62 { int a0; int a1; int a2; int a3; int a4; int a5; std::string s; int b0; int b1;  };
struct S63 { int a0; int a1; int a2; int a3; int a4; int a5; std::string s; int b0; int b1; int b2;  };
struct S70 { int a0; int a1; int a2; int a3; int a4; int a5; int a6; std::string s;  };
struct S71 { int a0; int a1; int a2; int a3; int a4; int a5; int a6; std::string s; int b0;  };
struct S72 { int a0; int a1; int a2; int a3; int a4; int a5; int a6; std::string s; int b0; int b1;  };
struct S80 { int a0; int a1; int a2; int a3; int a4; int a5; int a6; int a7; std::string s;  };
struct S81 { int a0; int a1; int a2; int a3; int a4; int a5; int a6; int a7; std::string s; int b0;  };
extern volatile const void* g_sink; typedef std::map<int, std::string> MapIS; typedef std::pair<int, std::string> PairIS; typedef std::pair<std::string, std::string> PairSS;
template<int N> struct Far { int a[N]; Far(); Far(const Far& o); Far& operator=(const Far& o); ~Far(); bool operator<(const Far& o) const { return a[0] < o.a[0]; } };
template<int N> KEEP Far<N>::Far() { for (int i = 0; i < N; ++i) a[i] = g_isink + N; }
template<int N> KEEP Far<N>::Far(const Far& o) { for (int i = 0; i < N; ++i) a[i] = o.a[i] + g_isink; g_isink = N; }
template<int N> KEEP Far<N>& Far<N>::operator=(const Far& o) { for (int i = 0; i < N; ++i) a[i] = o.a[i] - g_isink; g_isink = N + 100; return *this; }
template<int N> KEEP Far<N>::~Far() { g_isink = a[0] + N; g_sink = this; }
template<int N> struct Cop { int a[N]; Cop(); Cop(const Cop& o); bool operator<(const Cop& o) const { return a[0] < o.a[0]; } };
template<int N> KEEP Cop<N>::Cop() { for (int i = 0; i < N; ++i) a[i] = g_isink * N; }
template<int N> KEEP Cop<N>::Cop(const Cop& o) { for (int i = 0; i < N; ++i) a[i] = o.a[i] * g_isink; g_isink = N + 200; }
struct Dbl { double d; }; struct Dbl2 { double d; int a; }; struct Dbl3 { double x, y, z; }; struct Dbl4 { double x, y, z; int a; }; struct Lng { __int64 d; int a, b; }; struct SDbl { std::string s; double d; }; struct DblS { double d; std::string s; };
struct Vec4 { float x, y, z, w; Vec4() {} Vec4(const Vec4& o) : x(o.x), y(o.y), z(o.z), w(o.w) {} }; struct Box { Vec3 a, b; }; struct IVec { int a; Vec3 b; }; struct VecI { Vec3 b; int a; }; struct Ids { Id8 a, b; }; struct IdI { Id8 a; int b; }; struct IId { int b; Id8 a; };
template<class T> struct Held { static T v; }; template<class T> T Held<T>::v; template<class T> T& gl() { return Held<T>::v; }
template<class T> T& at(int n) { return ((T*)g_pointer)[n]; }

template<class K, class T> KEEP void m_index(int n) { Held<std::map<K, T> >::v[at<K>(1)] = at<T>(2); }
template<class K, class T> KEEP void m_insert(int n) { Held<std::map<K, T> >::v.insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K, class T> KEEP void m_find(int n) { std::map<K, T>& m = Held<std::map<K, T> >::v; g_isink = m.find(at<K>(1)) == m.end(); }
template<class K, class T> KEEP void m_erase(int n) { Held<std::map<K, T> >::v.erase(at<K>(1)); }
template<class K, class T> KEEP void m_step(int n) { std::map<K, T>& m = Held<std::map<K, T> >::v; m.erase(m.begin()); }
template<class K, class T> KEEP void m_copy(int n) { g_pointer = new std::map<K, T>(Held<std::map<K, T> >::v); }
template<class K, class T> KEEP void m_assign(int n) { Held<std::map<K, T> >::v = at<std::map<K, T> >(n + 1); }
template<class K, class T> KEEP void m_clear(int n) { Held<std::map<K, T> >::v.clear(); }
template<class K, class T> KEEP void m_drop(int n) { delete &Held<std::map<K, T> >::v; }
template<class K, class T> KEEP void m_new(int) { g_pointer = new std::map<K, T>; }
#define M(K, T) m_index<K, T >, m_insert<K, T >, m_find<K, T >, m_erase<K, T >, m_step<K, T >, m_copy<K, T >, m_assign<K, T >, m_clear<K, T >, m_drop<K, T >, m_new<K, T >
template<class K> KEEP void s_insert(int n) { Held<std::set<K> >::v.insert(at<K>(1)); }
template<class K> KEEP void s_erase(int n) { Held<std::set<K> >::v.erase(at<K>(1)); }
template<class K> KEEP void s_copy(int n) { g_pointer = new std::set<K>(Held<std::set<K> >::v); }
template<class K> KEEP void s_drop(int n) { delete &Held<std::set<K> >::v; }
#define S(K) s_insert<K >, s_erase<K >, s_copy<K >, s_drop<K >
template<class T> KEEP void l_push(int n) { Held<std::list<T> >::v.push_back(at<T>(1)); }
template<class T> KEEP void l_front(int n) { Held<std::list<T> >::v.push_front(at<T>(1)); }
template<class T> KEEP void l_copy(int n) { g_pointer = new std::list<T>(Held<std::list<T> >::v); }
template<class T> KEEP void l_drop(int n) { delete &Held<std::list<T> >::v; }
template<class T> KEEP void l_pop(int n) { Held<std::list<T> >::v.pop_front(); }
template<class T> KEEP void d_push(int n) { Held<std::deque<T> >::v.push_back(at<T>(1)); }
template<class T> KEEP void d_pop(int n) { Held<std::deque<T> >::v.pop_front(); }
#define L(T) l_push<T >, l_front<T >, l_copy<T >, l_drop<T >, l_pop<T >, d_push<T >, d_pop<T >
void (* volatile k_m[])(int) = { m_assign<int, int >,
    m_assign<int, void* >,
    m_assign<int, float >,
    m_assign<int, bool >,
    m_assign<int, Counted >,
    m_assign<int, Shared >,
    m_assign<int, std::string >,
    m_assign<int, Id8 >,
    m_assign<int, Pod<2> >,
    m_assign<int, Pod<3> >,
    m_assign<int, Pod<4> >,
    m_assign<int, Pod<5> >,
    m_assign<int, Pod<6> >,
    m_assign<int, Ints >,
    m_assign<int, S01 >,
    m_assign<int, S10 >,
    m_assign<int, S02 >,
    m_assign<int, S11 >,
    m_assign<int, std::map<int, int>  >,
    m_assign<int, std::set<int>  >,
    m_assign<int, std::map<std::string, int>  >,
    m_assign<int, std::set<std::string>  >,
    m_assign<int, std::map<int, Counted>  >,
    m_assign<int, std::list<int>  >,
    m_assign<void*, int >,
    m_assign<void*, void* >,
    m_assign<void*, float >,
    m_assign<void*, bool >,
    m_assign<void*, Counted >,
    m_assign<void*, Shared >,
    m_assign<void*, std::string >,
    m_assign<void*, Id8 >,
    m_assign<void*, Pod<2> >,
    m_assign<void*, Pod<3> >,
    m_assign<void*, Pod<4> >,
    m_assign<void*, Pod<5> >,
    m_assign<void*, Pod<6> >,
    m_assign<void*, Ints >,
    m_assign<void*, S01 >,
    m_assign<void*, S10 >,
    m_assign<void*, S02 >,
    m_assign<void*, S11 >,
    m_assign<void*, std::map<int, int>  >,
    m_assign<void*, std::set<int>  >,
    m_assign<void*, std::map<std::string, int>  >,
    m_assign<void*, std::set<std::string>  >,
    m_assign<void*, std::map<int, Counted>  >,
    m_assign<void*, std::list<int>  >,
    m_assign<std::string, int >,
    m_assign<std::string, void* >,
    m_assign<std::string, float >,
    m_assign<std::string, bool >,
    m_assign<std::string, Counted >,
    m_assign<std::string, Shared >,
    m_assign<std::string, std::string >,
    m_assign<std::string, Id8 >,
    m_assign<std::string, Pod<2> >,
    m_assign<std::string, Pod<3> >,
    m_assign<std::string, Pod<4> >,
    m_assign<std::string, Pod<5> >,
    m_assign<std::string, Pod<6> >,
    m_assign<std::string, Ints >,
    m_assign<std::string, S01 >,
    m_assign<std::string, S10 >,
    m_assign<std::string, S02 >,
    m_assign<std::string, S11 >,
    m_assign<std::string, std::map<int, int>  >,
    m_assign<std::string, std::set<int>  >,
    m_assign<std::string, std::map<std::string, int>  >,
    m_assign<std::string, std::set<std::string>  >,
    m_assign<std::string, std::map<int, Counted>  >,
    m_assign<std::string, std::list<int>  >,
    m_assign<Id8, int >,
    m_assign<Id8, void* >,
    m_assign<Id8, float >,
    m_assign<Id8, bool >,
    m_assign<Id8, Counted >,
    m_assign<Id8, Shared >,
    m_assign<Id8, std::string >,
    m_assign<Id8, Id8 >,
    m_assign<Id8, Pod<2> >,
    m_assign<Id8, Pod<3> >,
    m_assign<Id8, Pod<4> >,
    m_assign<Id8, Pod<5> >,
    m_assign<Id8, Pod<6> >,
    m_assign<Id8, Ints >,
    m_assign<Id8, S01 >,
    m_assign<Id8, S10 >,
    m_assign<Id8, S02 >,
    m_assign<Id8, S11 >,
    m_assign<Id8, std::map<int, int>  >,
    m_assign<Id8, std::set<int>  >,
    m_assign<Id8, std::map<std::string, int>  >,
    m_assign<Id8, std::set<std::string>  >,
    m_assign<Id8, std::map<int, Counted>  >,
    m_assign<Id8, std::list<int>  >,
    m_assign<C3, int >,
    m_assign<C3, void* >,
    m_assign<C3, float >,
    m_assign<C3, bool >,
    m_assign<C3, Counted >,
    m_assign<C3, Shared >,
    m_assign<C3, std::string >,
    m_assign<C3, Id8 >,
    m_assign<C3, Pod<2> >,
    m_assign<C3, Pod<3> >,
    m_assign<C3, Pod<4> >,
    m_assign<C3, Pod<5> >,
    m_assign<C3, Pod<6> >,
    m_assign<C3, Ints >,
    m_assign<C3, S01 >,
    m_assign<C3, S10 >,
    m_assign<C3, S02 >,
    m_assign<C3, S11 >,
    m_assign<C3, std::map<int, int>  >,
    m_assign<C3, std::set<int>  >,
    m_assign<C3, std::map<std::string, int>  >,
    m_assign<C3, std::set<std::string>  >,
    m_assign<C3, std::map<int, Counted>  >,
    m_assign<C3, std::list<int>  >,
    m_assign<C4, int >,
    m_assign<C4, void* >,
    m_assign<C4, float >,
    m_assign<C4, bool >,
    m_assign<C4, Counted >,
    m_assign<C4, Shared >,
    m_assign<C4, std::string >,
    m_assign<C4, Id8 >,
    m_assign<C4, Pod<2> >,
    m_assign<C4, Pod<3> >,
    m_assign<C4, Pod<4> >,
    m_assign<C4, Pod<5> >,
    m_assign<C4, Pod<6> >,
    m_assign<C4, Ints >,
    m_assign<C4, S01 >,
    m_assign<C4, S10 >,
    m_assign<C4, S02 >,
    m_assign<C4, S11 >,
    m_assign<C4, std::map<int, int>  >,
    m_assign<C4, std::set<int>  >,
    m_assign<C4, std::map<std::string, int>  >,
    m_assign<C4, std::set<std::string>  >,
    m_assign<C4, std::map<int, Counted>  >,
    m_assign<C4, std::list<int>  > };
KEEP void vector_users(int n) { m_assign<int, int >(n); m_assign<int, void* >(n); m_assign<int, float >(n); m_assign<int, bool >(n); m_assign<int, Counted >(n); m_assign<int, Shared >(n); m_assign<int, std::string >(n); m_assign<int, Id8 >(n); m_assign<int, Pod<2> >(n); m_assign<int, Pod<3> >(n); m_assign<int, Pod<4> >(n); m_assign<int, Pod<5> >(n); m_assign<int, Pod<6> >(n); m_assign<int, Ints >(n); m_assign<int, S01 >(n); m_assign<int, S10 >(n); m_assign<int, S02 >(n); m_assign<int, S11 >(n); m_assign<int, std::map<int, int>  >(n); m_assign<int, std::set<int>  >(n); m_assign<int, std::map<std::string, int>  >(n); m_assign<int, std::set<std::string>  >(n); m_assign<int, std::map<int, Counted>  >(n); m_assign<int, std::list<int>  >(n); m_assign<void*, int >(n); m_assign<void*, void* >(n); m_assign<void*, float >(n); m_assign<void*, bool >(n); m_assign<void*, Counted >(n); m_assign<void*, Shared >(n); m_assign<void*, std::string >(n); m_assign<void*, Id8 >(n); m_assign<void*, Pod<2> >(n); m_assign<void*, Pod<3> >(n); m_assign<void*, Pod<4> >(n); m_assign<void*, Pod<5> >(n); m_assign<void*, Pod<6> >(n); m_assign<void*, Ints >(n); m_assign<void*, S01 >(n); m_assign<void*, S10 >(n); m_assign<void*, S02 >(n); m_assign<void*, S11 >(n); m_assign<void*, std::map<int, int>  >(n); m_assign<void*, std::set<int>  >(n); m_assign<void*, std::map<std::string, int>  >(n); m_assign<void*, std::set<std::string>  >(n); m_assign<void*, std::map<int, Counted>  >(n); m_assign<void*, std::list<int>  >(n); m_assign<std::string, int >(n); m_assign<std::string, void* >(n); m_assign<std::string, float >(n); m_assign<std::string, bool >(n); m_assign<std::string, Counted >(n); m_assign<std::string, Shared >(n); m_assign<std::string, std::string >(n); m_assign<std::string, Id8 >(n); m_assign<std::string, Pod<2> >(n); m_assign<std::string, Pod<3> >(n); m_assign<std::string, Pod<4> >(n); m_assign<std::string, Pod<5> >(n); m_assign<std::string, Pod<6> >(n); m_assign<std::string, Ints >(n); m_assign<std::string, S01 >(n); m_assign<std::string, S10 >(n); m_assign<std::string, S02 >(n); m_assign<std::string, S11 >(n); m_assign<std::string, std::map<int, int>  >(n); m_assign<std::string, std::set<int>  >(n); m_assign<std::string, std::map<std::string, int>  >(n); m_assign<std::string, std::set<std::string>  >(n); m_assign<std::string, std::map<int, Counted>  >(n); m_assign<std::string, std::list<int>  >(n); m_assign<Id8, int >(n); m_assign<Id8, void* >(n); m_assign<Id8, float >(n); m_assign<Id8, bool >(n); m_assign<Id8, Counted >(n); m_assign<Id8, Shared >(n); m_assign<Id8, std::string >(n); m_assign<Id8, Id8 >(n); m_assign<Id8, Pod<2> >(n); m_assign<Id8, Pod<3> >(n); m_assign<Id8, Pod<4> >(n); m_assign<Id8, Pod<5> >(n); m_assign<Id8, Pod<6> >(n); m_assign<Id8, Ints >(n); m_assign<Id8, S01 >(n); m_assign<Id8, S10 >(n); m_assign<Id8, S02 >(n); m_assign<Id8, S11 >(n); m_assign<Id8, std::map<int, int>  >(n); m_assign<Id8, std::set<int>  >(n); m_assign<Id8, std::map<std::string, int>  >(n); m_assign<Id8, std::set<std::string>  >(n); m_assign<Id8, std::map<int, Counted>  >(n); m_assign<Id8, std::list<int>  >(n); m_assign<C3, int >(n); m_assign<C3, void* >(n); m_assign<C3, float >(n); m_assign<C3, bool >(n); m_assign<C3, Counted >(n); m_assign<C3, Shared >(n); m_assign<C3, std::string >(n); m_assign<C3, Id8 >(n); m_assign<C3, Pod<2> >(n); m_assign<C3, Pod<3> >(n); m_assign<C3, Pod<4> >(n); m_assign<C3, Pod<5> >(n); m_assign<C3, Pod<6> >(n); m_assign<C3, Ints >(n); m_assign<C3, S01 >(n); m_assign<C3, S10 >(n); m_assign<C3, S02 >(n); m_assign<C3, S11 >(n); m_assign<C3, std::map<int, int>  >(n); m_assign<C3, std::set<int>  >(n); m_assign<C3, std::map<std::string, int>  >(n); m_assign<C3, std::set<std::string>  >(n); m_assign<C3, std::map<int, Counted>  >(n); m_assign<C3, std::list<int>  >(n); m_assign<C4, int >(n); m_assign<C4, void* >(n); m_assign<C4, float >(n); m_assign<C4, bool >(n); m_assign<C4, Counted >(n); m_assign<C4, Shared >(n); m_assign<C4, std::string >(n); m_assign<C4, Id8 >(n); m_assign<C4, Pod<2> >(n); m_assign<C4, Pod<3> >(n); m_assign<C4, Pod<4> >(n); m_assign<C4, Pod<5> >(n); m_assign<C4, Pod<6> >(n); m_assign<C4, Ints >(n); m_assign<C4, S01 >(n); m_assign<C4, S10 >(n); m_assign<C4, S02 >(n); m_assign<C4, S11 >(n); m_assign<C4, std::map<int, int>  >(n); m_assign<C4, std::set<int>  >(n); m_assign<C4, std::map<std::string, int>  >(n); m_assign<C4, std::set<std::string>  >(n); m_assign<C4, std::map<int, Counted>  >(n); m_assign<C4, std::list<int>  >(n); }
