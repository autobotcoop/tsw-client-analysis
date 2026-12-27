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
template<class T> struct Held { static T v; }; template<class T> T Held<T>::v;
template<int N> struct Out { int a[N]; Out(); Out(const Out& o); Out& operator=(const Out& o); ~Out(); bool operator<(const Out& o) const { return a[0] < o.a[0]; } };
template<int N> struct Own { int a[N]; void* p; Own() : p(0) {} Own(const Own& o) : p(o.p) { for (int i = 0; i < N; ++i) a[i] = o.a[i]; } ~Own() { if (p) operator delete(p); } Own& operator=(const Own& o) { a[0] = o.a[0]; return *this; } bool operator<(const Own& o) const { return a[0] < o.a[0]; } };
struct Own0 { void* p; Own0() : p(0) {} Own0(const Own0& o) : p(o.p) {} ~Own0() { if (p) operator delete(p); } bool operator<(const Own0& o) const { return p < o.p; } };
struct OwnA { void* p; int a, b; OwnA() : p(0) {} OwnA(const OwnA& o) : p(o.p), a(o.a), b(o.b) {} ~OwnA() { if (p) operator delete(p); } bool operator<(const OwnA& o) const { return p < o.p; } };
template<class K, class T> KEEP void gm_index(int n) { Held<std::map<K, T> >::v[at<K>(1)] = at<T>(2); }
template<class K, class T> KEEP void gm_insert(int n) { Held<std::map<K, T> >::v.insert(std::pair<const K, T>(at<K>(1), at<T>(2))); }
template<class K> KEEP void gs_insert(int n) { Held<std::set<K> >::v.insert(at<K>(1)); }
template<int N> struct Mid { int pad[N]; Target t; }; template<int N> struct PtrAt { Mid<N>* p; PtrAt() : p(0) {} PtrAt(const PtrAt& o) { p = 0; if (o.p) { p = o.p; Target* q = &o.p->t; if (q->count != OWN) _InterlockedExchangeAdd(&q->count, 1); else q->s3(); } }
 ~PtrAt() { if (p) { Target* q = &p->t; p = 0; FUN_00402890(q); } } PtrAt& operator=(const PtrAt& o) { p = o.p; return *this; } bool operator<(const PtrAt& o) const { return p < o.p; } };
template<class A, class B> struct Two { A a; B b; bool operator<(const Two& o) const { return a < o.a; } };
template<int N> struct Buf { int a[N]; Buf() {} Buf(const Buf& o) { for (int i = 0; i < N; ++i) a[i] = o.a[i]; } bool operator<(const Buf& o) const { return a[0] < o.a[0]; } };
bool operator<(const IP& a, const IP& b) { return a.a < b.a; }
bool operator<(const VI& a, const VI& b) { return a.a < b.a; }
bool operator<(const IVec& a, const IVec& b) { return a.a < b.a; }
bool operator<(const PI& a, const PI& b) { return a.a < b.a; } bool operator<(const SP& a, const SP& b) { return a.s < b.s; } bool operator<(const S01& a, const S01& b) { return a.s < b.s; } bool operator<(const S10& a, const S10& b) { return a.a0 < b.a0; } bool operator<(const S11& a, const S11& b) { return a.a0 < b.a0; } bool operator<(const D0& a, const D0& b) { return a.s < b.s; }
void (* volatile k_m[])(int) = { m_index<int, int >,
    m_insert<int, int >,
    m_insert<Out<1>, int >,
    m_insert<Out<1>, bool >,
    m_insert<Out<1>, Id8 >,
    m_insert<Out<1>, Counted >,
    m_insert<Out<1>, Shared >,
    m_insert<Out<1>, Own0 >,
    m_insert<Out<1>, std::string >,
    m_insert<Out<1>, Ints >,
    m_insert<Out<1>, Out<1> >,
    m_insert<Out<1>, Out<2> >,
    m_insert<Out<1>, Out<4> >,
    m_insert<Out<1>, Out<7> >,
    m_insert<Out<1>, Pod<2> >,
    m_insert<Out<1>, Pod<3> >,
    m_insert<Out<1>, Pod<4> >,
    m_insert<Out<1>, Pod<5> >,
    m_insert<Out<1>, Pod<6> >,
    m_insert<Out<1>, Pod<7> >,
    m_insert<Out<1>, Pod<8> >,
    m_insert<Out<1>, std::set<int>  >,
    m_insert<Out<2>, int >,
    m_insert<Out<2>, bool >,
    m_insert<Out<2>, Id8 >,
    m_insert<Out<2>, Counted >,
    m_insert<Out<2>, Shared >,
    m_insert<Out<2>, Own0 >,
    m_insert<Out<2>, std::string >,
    m_insert<Out<2>, Ints >,
    m_insert<Out<2>, Out<1> >,
    m_insert<Out<2>, Out<2> >,
    m_insert<Out<2>, Out<4> >,
    m_insert<Out<2>, Out<7> >,
    m_insert<Out<2>, Pod<2> >,
    m_insert<Out<2>, Pod<3> >,
    m_insert<Out<2>, Pod<4> >,
    m_insert<Out<2>, Pod<5> >,
    m_insert<Out<2>, Pod<6> >,
    m_insert<Out<2>, Pod<7> >,
    m_insert<Out<2>, Pod<8> >,
    m_insert<Out<2>, std::set<int>  >,
    m_insert<Out<3>, int >,
    m_insert<Out<3>, bool >,
    m_insert<Out<3>, Id8 >,
    m_insert<Out<3>, Counted >,
    m_insert<Out<3>, Shared >,
    m_insert<Out<3>, Own0 >,
    m_insert<Out<3>, std::string >,
    m_insert<Out<3>, Ints >,
    m_insert<Out<3>, Out<1> >,
    m_insert<Out<3>, Out<2> >,
    m_insert<Out<3>, Out<4> >,
    m_insert<Out<3>, Out<7> >,
    m_insert<Out<3>, Pod<2> >,
    m_insert<Out<3>, Pod<3> >,
    m_insert<Out<3>, Pod<4> >,
    m_insert<Out<3>, Pod<5> >,
    m_insert<Out<3>, Pod<6> >,
    m_insert<Out<3>, Pod<7> >,
    m_insert<Out<3>, Pod<8> >,
    m_insert<Out<3>, std::set<int>  >,
    m_insert<Out<4>, int >,
    m_insert<Out<4>, bool >,
    m_insert<Out<4>, Id8 >,
    m_insert<Out<4>, Counted >,
    m_insert<Out<4>, Shared >,
    m_insert<Out<4>, Own0 >,
    m_insert<Out<4>, std::string >,
    m_insert<Out<4>, Ints >,
    m_insert<Out<4>, Out<1> >,
    m_insert<Out<4>, Out<2> >,
    m_insert<Out<4>, Out<4> >,
    m_insert<Out<4>, Out<7> >,
    m_insert<Out<4>, Pod<2> >,
    m_insert<Out<4>, Pod<3> >,
    m_insert<Out<4>, Pod<4> >,
    m_insert<Out<4>, Pod<5> >,
    m_insert<Out<4>, Pod<6> >,
    m_insert<Out<4>, Pod<7> >,
    m_insert<Out<4>, Pod<8> >,
    m_insert<Out<4>, std::set<int>  >,
    m_insert<Out<5>, int >,
    m_insert<Out<5>, bool >,
    m_insert<Out<5>, Id8 >,
    m_insert<Out<5>, Counted >,
    m_insert<Out<5>, Shared >,
    m_insert<Out<5>, Own0 >,
    m_insert<Out<5>, std::string >,
    m_insert<Out<5>, Ints >,
    m_insert<Out<5>, Out<1> >,
    m_insert<Out<5>, Out<2> >,
    m_insert<Out<5>, Out<4> >,
    m_insert<Out<5>, Out<7> >,
    m_insert<Out<5>, Pod<2> >,
    m_insert<Out<5>, Pod<3> >,
    m_insert<Out<5>, Pod<4> >,
    m_insert<Out<5>, Pod<5> >,
    m_insert<Out<5>, Pod<6> >,
    m_insert<Out<5>, Pod<7> >,
    m_insert<Out<5>, Pod<8> >,
    m_insert<Out<5>, std::set<int>  >,
    m_insert<Out<6>, int >,
    m_insert<Out<6>, bool >,
    m_insert<Out<6>, Id8 >,
    m_insert<Out<6>, Counted >,
    m_insert<Out<6>, Shared >,
    m_insert<Out<6>, Own0 >,
    m_insert<Out<6>, std::string >,
    m_insert<Out<6>, Ints >,
    m_insert<Out<6>, Out<1> >,
    m_insert<Out<6>, Out<2> >,
    m_insert<Out<6>, Out<4> >,
    m_insert<Out<6>, Out<7> >,
    m_insert<Out<6>, Pod<2> >,
    m_insert<Out<6>, Pod<3> >,
    m_insert<Out<6>, Pod<4> >,
    m_insert<Out<6>, Pod<5> >,
    m_insert<Out<6>, Pod<6> >,
    m_insert<Out<6>, Pod<7> >,
    m_insert<Out<6>, Pod<8> >,
    m_insert<Out<6>, std::set<int>  >,
    m_insert<Out<7>, int >,
    m_insert<Out<7>, bool >,
    m_insert<Out<7>, Id8 >,
    m_insert<Out<7>, Counted >,
    m_insert<Out<7>, Shared >,
    m_insert<Out<7>, Own0 >,
    m_insert<Out<7>, std::string >,
    m_insert<Out<7>, Ints >,
    m_insert<Out<7>, Out<1> >,
    m_insert<Out<7>, Out<2> >,
    m_insert<Out<7>, Out<4> >,
    m_insert<Out<7>, Out<7> >,
    m_insert<Out<7>, Pod<2> >,
    m_insert<Out<7>, Pod<3> >,
    m_insert<Out<7>, Pod<4> >,
    m_insert<Out<7>, Pod<5> >,
    m_insert<Out<7>, Pod<6> >,
    m_insert<Out<7>, Pod<7> >,
    m_insert<Out<7>, Pod<8> >,
    m_insert<Out<7>, std::set<int>  >,
    m_insert<Out<8>, int >,
    m_insert<Out<8>, bool >,
    m_insert<Out<8>, Id8 >,
    m_insert<Out<8>, Counted >,
    m_insert<Out<8>, Shared >,
    m_insert<Out<8>, Own0 >,
    m_insert<Out<8>, std::string >,
    m_insert<Out<8>, Ints >,
    m_insert<Out<8>, Out<1> >,
    m_insert<Out<8>, Out<2> >,
    m_insert<Out<8>, Out<4> >,
    m_insert<Out<8>, Out<7> >,
    m_insert<Out<8>, Pod<2> >,
    m_insert<Out<8>, Pod<3> >,
    m_insert<Out<8>, Pod<4> >,
    m_insert<Out<8>, Pod<5> >,
    m_insert<Out<8>, Pod<6> >,
    m_insert<Out<8>, Pod<7> >,
    m_insert<Out<8>, Pod<8> >,
    m_insert<Out<8>, std::set<int>  > };
KEEP void vector_users(int n) { m_index<int, int >(n); }
