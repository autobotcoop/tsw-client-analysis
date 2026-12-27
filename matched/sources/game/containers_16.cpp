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
struct S40 { int a0; int a1; int a2; int a3; std::string s;  };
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
template<class K> KEEP void s_hint(int n) { std::set<K>& m = at<std::set<K> >(n); m.insert(m.end(), at<K>(1)); }
template<class K, class T> KEEP void mm_insert(int n) { at<std::multimap<K, T> >(n).insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K, class T> KEEP void m_two(int n) { std::map<K, T>& m = at<std::map<K, T> >(n); m.insert(m.begin(), std::pair<const K, T>(at<K>(1), at<T>(2))); }
bool operator<(const IP& a, const IP& b) { return a.a < b.a; }
bool operator<(const VI& a, const VI& b) { return a.a < b.a; }
bool operator<(const IVec& a, const IVec& b) { return a.a < b.a; }
bool operator<(const PI& a, const PI& b) { return a.a < b.a; } bool operator<(const SP& a, const SP& b) { return a.s < b.s; } bool operator<(const S01& a, const S01& b) { return a.s < b.s; } bool operator<(const S10& a, const S10& b) { return a.a0 < b.a0; } bool operator<(const S11& a, const S11& b) { return a.a0 < b.a0; } bool operator<(const D0& a, const D0& b) { return a.s < b.s; }
void (* volatile k_m[])(int) = { m_index<int, int >,
    m_insert<int, int >,
    mm_insert<int, int >,
    mm_insert<int, bool >,
    mm_insert<int, Counted >,
    mm_insert<int, Shared >,
    mm_insert<int, std::string >,
    mm_insert<int, Id8 >,
    mm_insert<int, Ints >,
    mm_insert<int, Strings >,
    mm_insert<int, Pod<2> >,
    mm_insert<int, Pod<3> >,
    mm_insert<int, Pod<4> >,
    mm_insert<int, Pod<5> >,
    mm_insert<int, Pod<6> >,
    mm_insert<int, Pod<7> >,
    mm_insert<int, Pod<8> >,
    mm_insert<int, Pod<9> >,
    mm_insert<int, Pod<10> >,
    mm_insert<int, Pod<11> >,
    mm_insert<int, Pod<12> >,
    mm_insert<int, Cop<1> >,
    mm_insert<int, Cop<2> >,
    mm_insert<int, Cop<3> >,
    mm_insert<int, Cop<4> >,
    mm_insert<int, Cop<5> >,
    mm_insert<int, Cop<6> >,
    mm_insert<int, Far<1> >,
    mm_insert<int, Far<2> >,
    mm_insert<int, Far<3> >,
    mm_insert<int, Far<4> >,
    mm_insert<int, Far<5> >,
    mm_insert<int, Far<6> >,
    mm_insert<int, Vec3 >,
    mm_insert<int, Vec4 >,
    mm_insert<int, Box >,
    mm_insert<int, IVec >,
    mm_insert<int, S01 >,
    mm_insert<int, S02 >,
    mm_insert<int, S03 >,
    mm_insert<int, S04 >,
    mm_insert<int, S10 >,
    mm_insert<int, S11 >,
    mm_insert<int, S12 >,
    mm_insert<int, S20 >,
    mm_insert<int, S21 >,
    mm_insert<int, S30 >,
    mm_insert<int, S40 >,
    mm_insert<int, D0 >,
    mm_insert<void*, int >,
    mm_insert<void*, bool >,
    mm_insert<void*, Counted >,
    mm_insert<void*, Shared >,
    mm_insert<void*, std::string >,
    mm_insert<void*, Id8 >,
    mm_insert<void*, Ints >,
    mm_insert<void*, Strings >,
    mm_insert<void*, Pod<2> >,
    mm_insert<void*, Pod<3> >,
    mm_insert<void*, Pod<4> >,
    mm_insert<void*, Pod<5> >,
    mm_insert<void*, Pod<6> >,
    mm_insert<void*, Pod<7> >,
    mm_insert<void*, Pod<8> >,
    mm_insert<void*, Pod<9> >,
    mm_insert<void*, Pod<10> >,
    mm_insert<void*, Pod<11> >,
    mm_insert<void*, Pod<12> >,
    mm_insert<void*, Cop<1> >,
    mm_insert<void*, Cop<2> >,
    mm_insert<void*, Cop<3> >,
    mm_insert<void*, Cop<4> >,
    mm_insert<void*, Cop<5> >,
    mm_insert<void*, Cop<6> >,
    mm_insert<void*, Far<1> >,
    mm_insert<void*, Far<2> >,
    mm_insert<void*, Far<3> >,
    mm_insert<void*, Far<4> >,
    mm_insert<void*, Far<5> >,
    mm_insert<void*, Far<6> >,
    mm_insert<void*, Vec3 >,
    mm_insert<void*, Vec4 >,
    mm_insert<void*, Box >,
    mm_insert<void*, IVec >,
    mm_insert<void*, S01 >,
    mm_insert<void*, S02 >,
    mm_insert<void*, S03 >,
    mm_insert<void*, S04 >,
    mm_insert<void*, S10 >,
    mm_insert<void*, S11 >,
    mm_insert<void*, S12 >,
    mm_insert<void*, S20 >,
    mm_insert<void*, S21 >,
    mm_insert<void*, S30 >,
    mm_insert<void*, S40 >,
    mm_insert<void*, D0 >,
    mm_insert<Id8, int >,
    mm_insert<Id8, bool >,
    mm_insert<Id8, Counted >,
    mm_insert<Id8, Shared >,
    mm_insert<Id8, std::string >,
    mm_insert<Id8, Id8 >,
    mm_insert<Id8, Ints >,
    mm_insert<Id8, Strings >,
    mm_insert<Id8, Pod<2> >,
    mm_insert<Id8, Pod<3> >,
    mm_insert<Id8, Pod<4> >,
    mm_insert<Id8, Pod<5> >,
    mm_insert<Id8, Pod<6> >,
    mm_insert<Id8, Pod<7> >,
    mm_insert<Id8, Pod<8> >,
    mm_insert<Id8, Pod<9> >,
    mm_insert<Id8, Pod<10> >,
    mm_insert<Id8, Pod<11> >,
    mm_insert<Id8, Pod<12> >,
    mm_insert<Id8, Cop<1> >,
    mm_insert<Id8, Cop<2> >,
    mm_insert<Id8, Cop<3> >,
    mm_insert<Id8, Cop<4> >,
    mm_insert<Id8, Cop<5> >,
    mm_insert<Id8, Cop<6> >,
    mm_insert<Id8, Far<1> >,
    mm_insert<Id8, Far<2> >,
    mm_insert<Id8, Far<3> >,
    mm_insert<Id8, Far<4> >,
    mm_insert<Id8, Far<5> >,
    mm_insert<Id8, Far<6> >,
    mm_insert<Id8, Vec3 >,
    mm_insert<Id8, Vec4 >,
    mm_insert<Id8, Box >,
    mm_insert<Id8, IVec >,
    mm_insert<Id8, S01 >,
    mm_insert<Id8, S02 >,
    mm_insert<Id8, S03 >,
    mm_insert<Id8, S04 >,
    mm_insert<Id8, S10 >,
    mm_insert<Id8, S11 >,
    mm_insert<Id8, S12 >,
    mm_insert<Id8, S20 >,
    mm_insert<Id8, S21 >,
    mm_insert<Id8, S30 >,
    mm_insert<Id8, S40 >,
    mm_insert<Id8, D0 >,
    mm_insert<C4, int >,
    mm_insert<C4, bool >,
    mm_insert<C4, Counted >,
    mm_insert<C4, Shared >,
    mm_insert<C4, std::string >,
    mm_insert<C4, Id8 >,
    mm_insert<C4, Ints >,
    mm_insert<C4, Strings >,
    mm_insert<C4, Pod<2> >,
    mm_insert<C4, Pod<3> >,
    mm_insert<C4, Pod<4> >,
    mm_insert<C4, Pod<5> >,
    mm_insert<C4, Pod<6> >,
    mm_insert<C4, Pod<7> >,
    mm_insert<C4, Pod<8> >,
    mm_insert<C4, Pod<9> >,
    mm_insert<C4, Pod<10> >,
    mm_insert<C4, Pod<11> >,
    mm_insert<C4, Pod<12> >,
    mm_insert<C4, Cop<1> >,
    mm_insert<C4, Cop<2> >,
    mm_insert<C4, Cop<3> >,
    mm_insert<C4, Cop<4> >,
    mm_insert<C4, Cop<5> >,
    mm_insert<C4, Cop<6> >,
    mm_insert<C4, Far<1> >,
    mm_insert<C4, Far<2> >,
    mm_insert<C4, Far<3> >,
    mm_insert<C4, Far<4> >,
    mm_insert<C4, Far<5> >,
    mm_insert<C4, Far<6> >,
    mm_insert<C4, Vec3 >,
    mm_insert<C4, Vec4 >,
    mm_insert<C4, Box >,
    mm_insert<C4, IVec >,
    mm_insert<C4, S01 >,
    mm_insert<C4, S02 >,
    mm_insert<C4, S03 >,
    mm_insert<C4, S04 >,
    mm_insert<C4, S10 >,
    mm_insert<C4, S11 >,
    mm_insert<C4, S12 >,
    mm_insert<C4, S20 >,
    mm_insert<C4, S21 >,
    mm_insert<C4, S30 >,
    mm_insert<C4, S40 >,
    mm_insert<C4, D0 > };
KEEP void vector_users(int n) { m_index<int, int >(n); }
