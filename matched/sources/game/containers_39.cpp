// flags: /GS-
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

template<class K, class T> KEEP void m_index(int n) { gl<std::map<K, T> >()[at<K>(1)] = at<T>(2); }
template<class K, class T> KEEP void m_insert(int n) { gl<std::map<K, T> >().insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K, class T> KEEP void m_find(int n) { std::map<K, T>& m = gl<std::map<K, T> >(); g_isink = m.find(at<K>(1)) == m.end(); }
template<class K, class T> KEEP void m_erase(int n) { gl<std::map<K, T> >().erase(at<K>(1)); }
template<class K, class T> KEEP void m_step(int n) { std::map<K, T>& m = gl<std::map<K, T> >(); m.erase(m.begin()); }
template<class K, class T> KEEP void m_copy(int n) { g_pointer = new std::map<K, T>(gl<std::map<K, T> >()); }
template<class K, class T> KEEP void m_assign(int n) { gl<std::map<K, T> >() = at<std::map<K, T> >(n + 1); }
template<class K, class T> KEEP void m_clear(int n) { gl<std::map<K, T> >().clear(); }
template<class K, class T> KEEP void m_drop(int n) { delete &gl<std::map<K, T> >(); }
template<class K, class T> KEEP void m_new(int) { g_pointer = new std::map<K, T>; }
#define M(K, T) m_index<K, T >, m_insert<K, T >, m_find<K, T >, m_erase<K, T >, m_step<K, T >, m_copy<K, T >, m_assign<K, T >, m_clear<K, T >, m_drop<K, T >, m_new<K, T >
template<class K> KEEP void s_insert(int n) { gl<std::set<K> >().insert(at<K>(1)); }
template<class K> KEEP void s_erase(int n) { gl<std::set<K> >().erase(at<K>(1)); }
template<class K> KEEP void s_copy(int n) { g_pointer = new std::set<K>(gl<std::set<K> >()); }
template<class K> KEEP void s_drop(int n) { delete &gl<std::set<K> >(); }
#define S(K) s_insert<K >, s_erase<K >, s_copy<K >, s_drop<K >
template<class T> KEEP void l_push(int n) { gl<std::list<T> >().push_back(at<T>(1)); }
template<class T> KEEP void l_front(int n) { gl<std::list<T> >().push_front(at<T>(1)); }
template<class T> KEEP void l_copy(int n) { g_pointer = new std::list<T>(gl<std::list<T> >()); }
template<class T> KEEP void l_drop(int n) { delete &gl<std::list<T> >(); }
template<class T> KEEP void l_pop(int n) { gl<std::list<T> >().pop_front(); }
template<class T> KEEP void d_push(int n) { gl<std::deque<T> >().push_back(at<T>(1)); }
template<class T> KEEP void d_pop(int n) { gl<std::deque<T> >().pop_front(); }
#define L(T) l_push<T >, l_front<T >, l_copy<T >, l_drop<T >, l_pop<T >, d_push<T >, d_pop<T >
template<class T, int G> std::list<T>& li(int n) { return G ? gl<std::list<T> >() : at<std::list<T> >(n); }
template<class T, int G> KEEP void x_one(int n) { std::list<T>& a = li<T, G>(n); std::list<T>& b = at<std::list<T> >(n + 1); a.splice(a.end(), b, b.begin()); }
template<class T, int G> KEEP void x_all(int n) { std::list<T>& a = li<T, G>(n); a.splice(a.begin(), at<std::list<T> >(n + 1)); }
template<class T, int G> KEEP void x_some(int n) { std::list<T>& a = li<T, G>(n); std::list<T>& b = at<std::list<T> >(n + 1); a.splice(a.end(), b, b.begin(), b.end()); }
template<class T, int G> KEEP void x_own(int n) { std::list<T>& a = li<T, G>(n); a.splice(a.begin(), a, --a.end()); }
template<class T, int G> KEEP void x_put(int n) { std::list<T>& a = li<T, G>(n); a.insert(++a.begin(), at<T>(3)); }
template<class T, int G> KEEP void x_cut(int n) { std::list<T>& a = li<T, G>(n); a.erase(a.begin(), --a.end()); }
template<class T, int G> KEEP void x_clear(int n) { li<T, G>(n).clear(); }
template<class T, int G> KEEP void x_set(int n) { li<T, G>(n) = at<std::list<T> >(n + 1); }
void (* volatile k_m[])(int) = { x_one<int, 0>,
    x_all<int, 0>,
    x_some<int, 0>,
    x_own<int, 0>,
    x_put<int, 0>,
    x_cut<int, 0>,
    x_clear<int, 0>,
    x_set<int, 0>,
    x_one<Pod<2> , 0>,
    x_all<Pod<2> , 0>,
    x_some<Pod<2> , 0>,
    x_own<Pod<2> , 0>,
    x_put<Pod<2> , 0>,
    x_cut<Pod<2> , 0>,
    x_clear<Pod<2> , 0>,
    x_set<Pod<2> , 0>,
    x_one<Pod<3> , 0>,
    x_all<Pod<3> , 0>,
    x_some<Pod<3> , 0>,
    x_own<Pod<3> , 0>,
    x_put<Pod<3> , 0>,
    x_cut<Pod<3> , 0>,
    x_clear<Pod<3> , 0>,
    x_set<Pod<3> , 0>,
    x_one<Pod<4> , 0>,
    x_all<Pod<4> , 0>,
    x_some<Pod<4> , 0>,
    x_own<Pod<4> , 0>,
    x_put<Pod<4> , 0>,
    x_cut<Pod<4> , 0>,
    x_clear<Pod<4> , 0>,
    x_set<Pod<4> , 0>,
    x_one<Pod<6> , 0>,
    x_all<Pod<6> , 0>,
    x_some<Pod<6> , 0>,
    x_own<Pod<6> , 0>,
    x_put<Pod<6> , 0>,
    x_cut<Pod<6> , 0>,
    x_clear<Pod<6> , 0>,
    x_set<Pod<6> , 0>,
    x_one<Pod<12> , 0>,
    x_all<Pod<12> , 0>,
    x_some<Pod<12> , 0>,
    x_own<Pod<12> , 0>,
    x_put<Pod<12> , 0>,
    x_cut<Pod<12> , 0>,
    x_clear<Pod<12> , 0>,
    x_set<Pod<12> , 0>,
    x_one<std::string, 0>,
    x_all<std::string, 0>,
    x_some<std::string, 0>,
    x_own<std::string, 0>,
    x_put<std::string, 0>,
    x_cut<std::string, 0>,
    x_clear<std::string, 0>,
    x_set<std::string, 0>,
    x_one<Counted, 0>,
    x_all<Counted, 0>,
    x_some<Counted, 0>,
    x_own<Counted, 0>,
    x_put<Counted, 0>,
    x_cut<Counted, 0>,
    x_clear<Counted, 0>,
    x_set<Counted, 0>,
    x_one<Shared, 0>,
    x_all<Shared, 0>,
    x_some<Shared, 0>,
    x_own<Shared, 0>,
    x_put<Shared, 0>,
    x_cut<Shared, 0>,
    x_clear<Shared, 0>,
    x_set<Shared, 0>,
    x_one<S01, 0>,
    x_all<S01, 0>,
    x_some<S01, 0>,
    x_own<S01, 0>,
    x_put<S01, 0>,
    x_cut<S01, 0>,
    x_clear<S01, 0>,
    x_set<S01, 0>,
    x_one<Id8, 0>,
    x_all<Id8, 0>,
    x_some<Id8, 0>,
    x_own<Id8, 0>,
    x_put<Id8, 0>,
    x_cut<Id8, 0>,
    x_clear<Id8, 0>,
    x_set<Id8, 0>,
    x_one<int, 1>,
    x_all<int, 1>,
    x_some<int, 1>,
    x_own<int, 1>,
    x_put<int, 1>,
    x_cut<int, 1>,
    x_clear<int, 1>,
    x_set<int, 1>,
    x_one<Pod<2> , 1>,
    x_all<Pod<2> , 1>,
    x_some<Pod<2> , 1>,
    x_own<Pod<2> , 1>,
    x_put<Pod<2> , 1>,
    x_cut<Pod<2> , 1>,
    x_clear<Pod<2> , 1>,
    x_set<Pod<2> , 1>,
    x_one<Pod<3> , 1>,
    x_all<Pod<3> , 1>,
    x_some<Pod<3> , 1>,
    x_own<Pod<3> , 1>,
    x_put<Pod<3> , 1>,
    x_cut<Pod<3> , 1>,
    x_clear<Pod<3> , 1>,
    x_set<Pod<3> , 1>,
    x_one<Pod<4> , 1>,
    x_all<Pod<4> , 1>,
    x_some<Pod<4> , 1>,
    x_own<Pod<4> , 1>,
    x_put<Pod<4> , 1>,
    x_cut<Pod<4> , 1>,
    x_clear<Pod<4> , 1>,
    x_set<Pod<4> , 1>,
    x_one<Pod<6> , 1>,
    x_all<Pod<6> , 1>,
    x_some<Pod<6> , 1>,
    x_own<Pod<6> , 1>,
    x_put<Pod<6> , 1>,
    x_cut<Pod<6> , 1>,
    x_clear<Pod<6> , 1>,
    x_set<Pod<6> , 1>,
    x_one<Pod<12> , 1>,
    x_all<Pod<12> , 1>,
    x_some<Pod<12> , 1>,
    x_own<Pod<12> , 1>,
    x_put<Pod<12> , 1>,
    x_cut<Pod<12> , 1>,
    x_clear<Pod<12> , 1>,
    x_set<Pod<12> , 1>,
    x_one<std::string, 1>,
    x_all<std::string, 1>,
    x_some<std::string, 1>,
    x_own<std::string, 1>,
    x_put<std::string, 1>,
    x_cut<std::string, 1>,
    x_clear<std::string, 1>,
    x_set<std::string, 1>,
    x_one<Counted, 1>,
    x_all<Counted, 1>,
    x_some<Counted, 1>,
    x_own<Counted, 1>,
    x_put<Counted, 1>,
    x_cut<Counted, 1>,
    x_clear<Counted, 1>,
    x_set<Counted, 1>,
    x_one<Shared, 1>,
    x_all<Shared, 1>,
    x_some<Shared, 1>,
    x_own<Shared, 1>,
    x_put<Shared, 1>,
    x_cut<Shared, 1>,
    x_clear<Shared, 1>,
    x_set<Shared, 1>,
    x_one<S01, 1>,
    x_all<S01, 1>,
    x_some<S01, 1>,
    x_own<S01, 1>,
    x_put<S01, 1>,
    x_cut<S01, 1>,
    x_clear<S01, 1>,
    x_set<S01, 1>,
    x_one<Id8, 1>,
    x_all<Id8, 1>,
    x_some<Id8, 1>,
    x_own<Id8, 1>,
    x_put<Id8, 1>,
    x_cut<Id8, 1>,
    x_clear<Id8, 1>,
    x_set<Id8, 1> };
KEEP void vector_users(int n) { x_one<int, 0>(n); x_all<int, 0>(n); x_some<int, 0>(n); x_own<int, 0>(n); x_put<int, 0>(n); x_cut<int, 0>(n); x_clear<int, 0>(n); x_set<int, 0>(n); x_one<Pod<2> , 0>(n); x_all<Pod<2> , 0>(n); x_some<Pod<2> , 0>(n); x_own<Pod<2> , 0>(n); x_put<Pod<2> , 0>(n); x_cut<Pod<2> , 0>(n); x_clear<Pod<2> , 0>(n); x_set<Pod<2> , 0>(n); x_one<Pod<3> , 0>(n); x_all<Pod<3> , 0>(n); x_some<Pod<3> , 0>(n); x_own<Pod<3> , 0>(n); x_put<Pod<3> , 0>(n); x_cut<Pod<3> , 0>(n); x_clear<Pod<3> , 0>(n); x_set<Pod<3> , 0>(n); x_one<Pod<4> , 0>(n); x_all<Pod<4> , 0>(n); x_some<Pod<4> , 0>(n); x_own<Pod<4> , 0>(n); x_put<Pod<4> , 0>(n); x_cut<Pod<4> , 0>(n); x_clear<Pod<4> , 0>(n); x_set<Pod<4> , 0>(n); x_one<Pod<6> , 0>(n); x_all<Pod<6> , 0>(n); x_some<Pod<6> , 0>(n); x_own<Pod<6> , 0>(n); x_put<Pod<6> , 0>(n); x_cut<Pod<6> , 0>(n); x_clear<Pod<6> , 0>(n); x_set<Pod<6> , 0>(n); x_one<Pod<12> , 0>(n); x_all<Pod<12> , 0>(n); x_some<Pod<12> , 0>(n); x_own<Pod<12> , 0>(n); x_put<Pod<12> , 0>(n); x_cut<Pod<12> , 0>(n); x_clear<Pod<12> , 0>(n); x_set<Pod<12> , 0>(n); x_one<std::string, 0>(n); x_all<std::string, 0>(n); x_some<std::string, 0>(n); x_own<std::string, 0>(n); x_put<std::string, 0>(n); x_cut<std::string, 0>(n); x_clear<std::string, 0>(n); x_set<std::string, 0>(n); x_one<Counted, 0>(n); x_all<Counted, 0>(n); x_some<Counted, 0>(n); x_own<Counted, 0>(n); x_put<Counted, 0>(n); x_cut<Counted, 0>(n); x_clear<Counted, 0>(n); x_set<Counted, 0>(n); x_one<Shared, 0>(n); x_all<Shared, 0>(n); x_some<Shared, 0>(n); x_own<Shared, 0>(n); x_put<Shared, 0>(n); x_cut<Shared, 0>(n); x_clear<Shared, 0>(n); x_set<Shared, 0>(n); x_one<S01, 0>(n); x_all<S01, 0>(n); x_some<S01, 0>(n); x_own<S01, 0>(n); x_put<S01, 0>(n); x_cut<S01, 0>(n); x_clear<S01, 0>(n); x_set<S01, 0>(n); x_one<Id8, 0>(n); x_all<Id8, 0>(n); x_some<Id8, 0>(n); x_own<Id8, 0>(n); x_put<Id8, 0>(n); x_cut<Id8, 0>(n); x_clear<Id8, 0>(n); x_set<Id8, 0>(n); x_one<int, 1>(n); x_all<int, 1>(n); x_some<int, 1>(n); x_own<int, 1>(n); x_put<int, 1>(n); x_cut<int, 1>(n); x_clear<int, 1>(n); x_set<int, 1>(n); x_one<Pod<2> , 1>(n); x_all<Pod<2> , 1>(n); x_some<Pod<2> , 1>(n); x_own<Pod<2> , 1>(n); x_put<Pod<2> , 1>(n); x_cut<Pod<2> , 1>(n); x_clear<Pod<2> , 1>(n); x_set<Pod<2> , 1>(n); x_one<Pod<3> , 1>(n); x_all<Pod<3> , 1>(n); x_some<Pod<3> , 1>(n); x_own<Pod<3> , 1>(n); x_put<Pod<3> , 1>(n); x_cut<Pod<3> , 1>(n); x_clear<Pod<3> , 1>(n); x_set<Pod<3> , 1>(n); x_one<Pod<4> , 1>(n); x_all<Pod<4> , 1>(n); x_some<Pod<4> , 1>(n); x_own<Pod<4> , 1>(n); x_put<Pod<4> , 1>(n); x_cut<Pod<4> , 1>(n); x_clear<Pod<4> , 1>(n); x_set<Pod<4> , 1>(n); x_one<Pod<6> , 1>(n); x_all<Pod<6> , 1>(n); x_some<Pod<6> , 1>(n); x_own<Pod<6> , 1>(n); x_put<Pod<6> , 1>(n); x_cut<Pod<6> , 1>(n); x_clear<Pod<6> , 1>(n); x_set<Pod<6> , 1>(n); x_one<Pod<12> , 1>(n); x_all<Pod<12> , 1>(n); x_some<Pod<12> , 1>(n); x_own<Pod<12> , 1>(n); x_put<Pod<12> , 1>(n); x_cut<Pod<12> , 1>(n); x_clear<Pod<12> , 1>(n); x_set<Pod<12> , 1>(n); x_one<std::string, 1>(n); x_all<std::string, 1>(n); x_some<std::string, 1>(n); x_own<std::string, 1>(n); x_put<std::string, 1>(n); x_cut<std::string, 1>(n); x_clear<std::string, 1>(n); x_set<std::string, 1>(n); x_one<Counted, 1>(n); x_all<Counted, 1>(n); x_some<Counted, 1>(n); x_own<Counted, 1>(n); x_put<Counted, 1>(n); x_cut<Counted, 1>(n); x_clear<Counted, 1>(n); x_set<Counted, 1>(n); x_one<Shared, 1>(n); x_all<Shared, 1>(n); x_some<Shared, 1>(n); x_own<Shared, 1>(n); x_put<Shared, 1>(n); x_cut<Shared, 1>(n); x_clear<Shared, 1>(n); x_set<Shared, 1>(n); x_one<S01, 1>(n); x_all<S01, 1>(n); x_some<S01, 1>(n); x_own<S01, 1>(n); x_put<S01, 1>(n); x_cut<S01, 1>(n); x_clear<S01, 1>(n); x_set<S01, 1>(n); x_one<Id8, 1>(n); x_all<Id8, 1>(n); x_some<Id8, 1>(n); x_own<Id8, 1>(n); x_put<Id8, 1>(n); x_cut<Id8, 1>(n); x_clear<Id8, 1>(n); x_set<Id8, 1>(n); }
