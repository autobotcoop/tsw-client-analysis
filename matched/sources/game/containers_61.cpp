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
void (* volatile k_v[])(int) = { V(Far<1>),
    V(Far<2>),
    V(Far<3>),
    V(Far<4>),
    V(Far<5>),
    V(Far<6>),
    V(Far<7>),
    V(Far<8>),
    V(Far<9>),
    V(Far<10>),
    V(Far<11>),
    V(Far<12>),
    V(Far<13>),
    V(Far<14>),
    V(Far<15>),
    V(Far<16>),
    V(Far<17>),
    V(Far<18>),
    V(Far<19>),
    V(Far<20>),
    V(Far<21>),
    V(Far<22>),
    V(Far<23>),
    V(Far<24>),
    V(Far<25>),
    V(Far<26>),
    V(Far<27>),
    V(Far<28>),
    V(Far<29>),
    V(Far<30>),
    V(Far<31>),
    V(Far<32>),
    V(Far<33>),
    V(Far<34>),
    V(Far<35>) };

#define V_RUN(T) v_push<T >(n); v_reserve<T >(n); v_insert<T >(n); v_many<T >(n); v_range<T >(n); v_resize<T >(n); v_copy<T >(n); v_assign<T >(n); v_erase<T >(n); v_clear<T >(n); v_drop<T >(n);
KEEP void vector_users(int n) { V_RUN(Far<1>) 
    V_RUN(Far<2>) 
    V_RUN(Far<3>) 
    V_RUN(Far<4>) 
    V_RUN(Far<5>) 
    V_RUN(Far<6>) 
    V_RUN(Far<7>) 
    V_RUN(Far<8>) 
    V_RUN(Far<9>) 
    V_RUN(Far<10>) 
    V_RUN(Far<11>) 
    V_RUN(Far<12>) 
    V_RUN(Far<13>) 
    V_RUN(Far<14>) 
    V_RUN(Far<15>) 
    V_RUN(Far<16>) 
    V_RUN(Far<17>) 
    V_RUN(Far<18>) 
    V_RUN(Far<19>) 
    V_RUN(Far<20>) 
    V_RUN(Far<21>) 
    V_RUN(Far<22>) 
    V_RUN(Far<23>) 
    V_RUN(Far<24>) 
    V_RUN(Far<25>) 
    V_RUN(Far<26>) 
    V_RUN(Far<27>) 
    V_RUN(Far<28>) 
    V_RUN(Far<29>) 
    V_RUN(Far<30>) 
    V_RUN(Far<31>) 
    V_RUN(Far<32>) 
    V_RUN(Far<33>) 
    V_RUN(Far<34>) 
    V_RUN(Far<35>) }
