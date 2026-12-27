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
struct QD00 { std::string s; double d; };
struct QS00 { std::string s, t; };
struct QD01 { std::string s; double d; int b0; };
struct QS01 { std::string s, t; int b0; };
struct QD02 { std::string s; double d; int b0; int b1; };
struct QS02 { std::string s, t; int b0; int b1; };
struct QD03 { std::string s; double d; int b0; int b1; int b2; };
struct QS03 { std::string s, t; int b0; int b1; int b2; };
struct QD10 { int a0; std::string s; double d; };
struct QS10 { int a0; std::string s, t; };
struct QD11 { int a0; std::string s; double d; int b0; };
struct QS11 { int a0; std::string s, t; int b0; };
struct QD12 { int a0; std::string s; double d; int b0; int b1; };
struct QS12 { int a0; std::string s, t; int b0; int b1; };
struct QD13 { int a0; std::string s; double d; int b0; int b1; int b2; };
struct QS13 { int a0; std::string s, t; int b0; int b1; int b2; };
struct QD20 { int a0; int a1; std::string s; double d; };
struct QS20 { int a0; int a1; std::string s, t; };
struct QD21 { int a0; int a1; std::string s; double d; int b0; };
struct QS21 { int a0; int a1; std::string s, t; int b0; };
struct QD22 { int a0; int a1; std::string s; double d; int b0; int b1; };
struct QS22 { int a0; int a1; std::string s, t; int b0; int b1; };
struct QD23 { int a0; int a1; std::string s; double d; int b0; int b1; int b2; };
struct QS23 { int a0; int a1; std::string s, t; int b0; int b1; int b2; };
struct QD30 { int a0; int a1; int a2; std::string s; double d; };
struct QS30 { int a0; int a1; int a2; std::string s, t; };
struct QD31 { int a0; int a1; int a2; std::string s; double d; int b0; };
struct QS31 { int a0; int a1; int a2; std::string s, t; int b0; };
struct QD32 { int a0; int a1; int a2; std::string s; double d; int b0; int b1; };
struct QS32 { int a0; int a1; int a2; std::string s, t; int b0; int b1; };
struct QD33 { int a0; int a1; int a2; std::string s; double d; int b0; int b1; int b2; };
struct QS33 { int a0; int a1; int a2; std::string s, t; int b0; int b1; int b2; };
struct QF01 { std::string s; float f0; };
struct QF02 { std::string s; float f0; float f1; };
struct QF03 { std::string s; float f0; float f1; float f2; };
struct QF04 { std::string s; float f0; float f1; float f2; float f3; };
struct QF11 { int a0; std::string s; float f0; };
struct QF12 { int a0; std::string s; float f0; float f1; };
struct QF13 { int a0; std::string s; float f0; float f1; float f2; };
struct QF14 { int a0; std::string s; float f0; float f1; float f2; float f3; };
struct QF21 { int a0; int a1; std::string s; float f0; };
struct QF22 { int a0; int a1; std::string s; float f0; float f1; };
struct QF23 { int a0; int a1; std::string s; float f0; float f1; float f2; };
struct QF24 { int a0; int a1; std::string s; float f0; float f1; float f2; float f3; };
struct QB00 { std::string s; bool x; };
struct QT00 { std::string s, t, u; };
struct QB01 { std::string s; int b0; bool x; };
struct QT01 { std::string s, t, u; int b0; };
struct QB02 { std::string s; int b0; int b1; bool x; };
struct QT02 { std::string s, t, u; int b0; int b1; };
struct QB10 { int a0; std::string s; bool x; };
struct QT10 { int a0; std::string s, t, u; };
struct QB11 { int a0; std::string s; int b0; bool x; };
struct QT11 { int a0; std::string s, t, u; int b0; };
struct QB12 { int a0; std::string s; int b0; int b1; bool x; };
struct QT12 { int a0; std::string s, t, u; int b0; int b1; };
struct QB20 { int a0; int a1; std::string s; bool x; };
struct QT20 { int a0; int a1; std::string s, t, u; };
struct QB21 { int a0; int a1; std::string s; int b0; bool x; };
struct QT21 { int a0; int a1; std::string s, t, u; int b0; };
struct QB22 { int a0; int a1; std::string s; int b0; int b1; bool x; };
struct QT22 { int a0; int a1; std::string s, t, u; int b0; int b1; };
struct QP00 { Ptr<Target> p; };
struct QV00 { std::vector<int> v; };
struct QP01 { Ptr<Target> p; int b0; };
struct QV01 { std::vector<int> v; int b0; };
struct QH01 { Shared p; int b0; };
struct QP02 { Ptr<Target> p; int b0; int b1; };
struct QV02 { std::vector<int> v; int b0; int b1; };
struct QH02 { Shared p; int b0; int b1; };
struct QP03 { Ptr<Target> p; int b0; int b1; int b2; };
struct QV03 { std::vector<int> v; int b0; int b1; int b2; };
struct QH03 { Shared p; int b0; int b1; int b2; };
struct QP10 { int a0; Ptr<Target> p; };
struct QV10 { int a0; std::vector<int> v; };
struct QH10 { int a0; Shared p; };
struct QP11 { int a0; Ptr<Target> p; int b0; };
struct QV11 { int a0; std::vector<int> v; int b0; };
struct QH11 { int a0; Shared p; int b0; };
struct QP12 { int a0; Ptr<Target> p; int b0; int b1; };
struct QV12 { int a0; std::vector<int> v; int b0; int b1; };
struct QH12 { int a0; Shared p; int b0; int b1; };
struct QP13 { int a0; Ptr<Target> p; int b0; int b1; int b2; };
struct QV13 { int a0; std::vector<int> v; int b0; int b1; int b2; };
struct QH13 { int a0; Shared p; int b0; int b1; int b2; };
struct QP20 { int a0; int a1; Ptr<Target> p; };
struct QV20 { int a0; int a1; std::vector<int> v; };
struct QH20 { int a0; int a1; Shared p; };
struct QP21 { int a0; int a1; Ptr<Target> p; int b0; };
struct QV21 { int a0; int a1; std::vector<int> v; int b0; };
struct QH21 { int a0; int a1; Shared p; int b0; };
struct QP22 { int a0; int a1; Ptr<Target> p; int b0; int b1; };
struct QV22 { int a0; int a1; std::vector<int> v; int b0; int b1; };
struct QH22 { int a0; int a1; Shared p; int b0; int b1; };
struct QP23 { int a0; int a1; Ptr<Target> p; int b0; int b1; int b2; };
struct QV23 { int a0; int a1; std::vector<int> v; int b0; int b1; int b2; };
struct QH23 { int a0; int a1; Shared p; int b0; int b1; int b2; };
struct QP30 { int a0; int a1; int a2; Ptr<Target> p; };
struct QV30 { int a0; int a1; int a2; std::vector<int> v; };
struct QH30 { int a0; int a1; int a2; Shared p; };
struct QP31 { int a0; int a1; int a2; Ptr<Target> p; int b0; };
struct QV31 { int a0; int a1; int a2; std::vector<int> v; int b0; };
struct QH31 { int a0; int a1; int a2; Shared p; int b0; };
struct QP32 { int a0; int a1; int a2; Ptr<Target> p; int b0; int b1; };
struct QV32 { int a0; int a1; int a2; std::vector<int> v; int b0; int b1; };
struct QH32 { int a0; int a1; int a2; Shared p; int b0; int b1; };
struct QP33 { int a0; int a1; int a2; Ptr<Target> p; int b0; int b1; int b2; };
struct QV33 { int a0; int a1; int a2; std::vector<int> v; int b0; int b1; int b2; };
struct QH33 { int a0; int a1; int a2; Shared p; int b0; int b1; int b2; };
struct QX0 { virtual ~QX0() {} std::string s; };
struct QY0 { virtual ~QY0() {} };
struct QG0 { std::string s; Ptr<Target> p; std::vector<int> v; };
struct QX1 { virtual ~QX1() {} int a0; std::string s; };
struct QY1 { virtual ~QY1() {} int a0; };
struct QG1 { int a0; std::string s; Ptr<Target> p; std::vector<int> v; };
struct QX2 { virtual ~QX2() {} int a0; int a1; std::string s; };
struct QY2 { virtual ~QY2() {} int a0; int a1; };
struct QG2 { int a0; int a1; std::string s; Ptr<Target> p; std::vector<int> v; };
struct B2 { char c[2]; }; struct B3 { char c[3]; }; struct B5 { char c[5]; }; struct B6 { char c[6]; }; struct B10 { char c[10]; }; struct H1 { short a; }; struct H3 { short a, b, c; };
template<class T> T& at(int n) { return ((T*)g_pointer)[n]; }

template<class T> KEEP void v_push(int n) { gl<std::vector<T> >().push_back(at<T>(1)); }
template<class T> KEEP void v_reserve(int n) { gl<std::vector<T> >().reserve(g_isink); }
template<class T> KEEP void v_insert(int n) { std::vector<T>& v = gl<std::vector<T> >(); v.insert(v.begin() + g_isink, at<T>(2)); }
template<class T> KEEP void v_many(int n) { std::vector<T>& v = gl<std::vector<T> >(); v.insert(v.end(), g_isink, at<T>(2)); }
template<class T> KEEP void v_range(int n) { std::vector<T>& v = gl<std::vector<T> >(); std::vector<T>& w = at<std::vector<T> >(n + 1); v.insert(v.end(), w.begin(), w.end()); }
template<class T> KEEP void v_resize(int n) { gl<std::vector<T> >().resize(g_isink); }
template<class T> KEEP void v_copy(int n) { g_pointer = new std::vector<T>(gl<std::vector<T> >()); }
template<class T> KEEP void v_assign(int n) { gl<std::vector<T> >() = at<std::vector<T> >(n + 1); }
template<class T> KEEP void v_erase(int n) { std::vector<T>& v = gl<std::vector<T> >(); v.erase(v.begin() + g_isink); }
template<class T> KEEP void v_clear(int n) { gl<std::vector<T> >().clear(); }
template<class T> KEEP void v_drop(int n) { delete &gl<std::vector<T> >(); }
#define V(T) v_push<T >, v_reserve<T >, v_insert<T >, v_many<T >, v_range<T >, v_resize<T >, v_copy<T >, v_assign<T >, v_erase<T >, v_clear<T >, v_drop<T >
void (* volatile k_v[])(int) = { v_assign<char >,
    v_assign<bool >,
    v_assign<short >,
    v_assign<H1 >,
    v_assign<H3 >,
    v_assign<B2 >,
    v_assign<B3 >,
    v_assign<B5 >,
    v_assign<B6 >,
    v_assign<B10 >,
    v_assign<double >,
    v_assign<__int64 >,
    v_assign<int >,
    v_assign<void* >,
    v_assign<float >,
    v_assign<bool >,
    v_assign<Counted >,
    v_assign<Shared >,
    v_assign<std::string >,
    v_assign<Id8 >,
    v_assign<Pod<2> >,
    v_assign<Pod<3> >,
    v_assign<Pod<4> >,
    v_assign<Pod<5> >,
    v_assign<Pod<6> >,
    v_assign<Ints >,
    v_assign<S01 >,
    v_assign<S10 >,
    v_assign<S02 >,
    v_assign<S11 >,
    v_assign<Pod<7> >,
    v_assign<Pod<8> >,
    v_assign<Pod<9> >,
    v_assign<Pod<10> >,
    v_assign<Pod<11> >,
    v_assign<Pod<12> >,
    v_assign<Pod<13> >,
    v_assign<Pod<14> >,
    v_assign<Pod<15> >,
    v_assign<Pod<16> >,
    v_assign<Pod<17> >,
    v_assign<Pod<18> >,
    v_assign<Pod<19> >,
    v_assign<Pod<20> >,
    v_assign<Pod<21> >,
    v_assign<Pod<22> >,
    v_assign<Pod<23> >,
    v_assign<Pod<24> >,
    v_assign<Pod<25> >,
    v_assign<Pod<26> >,
    v_assign<Pod<27> >,
    v_assign<Pod<28> >,
    v_assign<Pod<29> >,
    v_assign<Pod<30> >,
    v_assign<Pod<31> >,
    v_assign<Pod<32> >,
    v_assign<Pod<33> >,
    v_assign<Pod<34> >,
    v_assign<Pod<35> >,
    v_assign<Pod<36> >,
    v_assign<Pod<37> >,
    v_assign<Pod<38> >,
    v_assign<Pod<39> >,
    v_assign<Pod<40> >,
    v_assign<QD00 >,
    v_assign<QS00 >,
    v_assign<QD01 >,
    v_assign<QS01 >,
    v_assign<QD02 >,
    v_assign<QS02 >,
    v_assign<QD03 >,
    v_assign<QS03 >,
    v_assign<QD10 >,
    v_assign<QS10 >,
    v_assign<QD11 >,
    v_assign<QS11 >,
    v_assign<QD12 >,
    v_assign<QS12 >,
    v_assign<QD13 >,
    v_assign<QS13 >,
    v_assign<QD20 >,
    v_assign<QS20 >,
    v_assign<QD21 >,
    v_assign<QS21 >,
    v_assign<QD22 >,
    v_assign<QS22 >,
    v_assign<QD23 >,
    v_assign<QS23 >,
    v_assign<QD30 >,
    v_assign<QS30 >,
    v_assign<QD31 >,
    v_assign<QS31 >,
    v_assign<QD32 >,
    v_assign<QS32 >,
    v_assign<QD33 >,
    v_assign<QS33 >,
    v_assign<QF01 >,
    v_assign<QF02 >,
    v_assign<QF03 >,
    v_assign<QF04 >,
    v_assign<QF11 >,
    v_assign<QF12 >,
    v_assign<QF13 >,
    v_assign<QF14 >,
    v_assign<QF21 >,
    v_assign<QF22 >,
    v_assign<QF23 >,
    v_assign<QF24 >,
    v_assign<QB00 >,
    v_assign<QT00 >,
    v_assign<QB01 >,
    v_assign<QT01 >,
    v_assign<QB02 >,
    v_assign<QT02 >,
    v_assign<QB10 >,
    v_assign<QT10 >,
    v_assign<QB11 >,
    v_assign<QT11 >,
    v_assign<QB12 >,
    v_assign<QT12 >,
    v_assign<QB20 >,
    v_assign<QT20 >,
    v_assign<QB21 >,
    v_assign<QT21 >,
    v_assign<QB22 >,
    v_assign<QT22 >,
    v_assign<QP00 >,
    v_assign<QV00 >,
    v_assign<QP01 >,
    v_assign<QV01 >,
    v_assign<QH01 >,
    v_assign<QP02 >,
    v_assign<QV02 >,
    v_assign<QH02 >,
    v_assign<QP03 >,
    v_assign<QV03 >,
    v_assign<QH03 >,
    v_assign<QP10 >,
    v_assign<QV10 >,
    v_assign<QH10 >,
    v_assign<QP11 >,
    v_assign<QV11 >,
    v_assign<QH11 >,
    v_assign<QP12 >,
    v_assign<QV12 >,
    v_assign<QH12 >,
    v_assign<QP13 >,
    v_assign<QV13 >,
    v_assign<QH13 >,
    v_assign<QP20 >,
    v_assign<QV20 >,
    v_assign<QH20 >,
    v_assign<QP21 >,
    v_assign<QV21 >,
    v_assign<QH21 >,
    v_assign<QP22 >,
    v_assign<QV22 >,
    v_assign<QH22 >,
    v_assign<QP23 >,
    v_assign<QV23 >,
    v_assign<QH23 >,
    v_assign<QP30 >,
    v_assign<QV30 >,
    v_assign<QH30 >,
    v_assign<QP31 >,
    v_assign<QV31 >,
    v_assign<QH31 >,
    v_assign<QP32 >,
    v_assign<QV32 >,
    v_assign<QH32 >,
    v_assign<QP33 >,
    v_assign<QV33 >,
    v_assign<QH33 >,
    v_assign<QX0 >,
    v_assign<QY0 >,
    v_assign<QG0 >,
    v_assign<QX1 >,
    v_assign<QY1 >,
    v_assign<QG1 >,
    v_assign<QX2 >,
    v_assign<QY2 >,
    v_assign<QG2 > };
KEEP void vector_users(int n) { v_assign<char >(n); v_assign<bool >(n); v_assign<short >(n); v_assign<H1 >(n); v_assign<H3 >(n); v_assign<B2 >(n); v_assign<B3 >(n); v_assign<B5 >(n); v_assign<B6 >(n); v_assign<B10 >(n); v_assign<double >(n); v_assign<__int64 >(n); v_assign<int >(n); v_assign<void* >(n); v_assign<float >(n); v_assign<bool >(n); v_assign<Counted >(n); v_assign<Shared >(n); v_assign<std::string >(n); v_assign<Id8 >(n); v_assign<Pod<2> >(n); v_assign<Pod<3> >(n); v_assign<Pod<4> >(n); v_assign<Pod<5> >(n); v_assign<Pod<6> >(n); v_assign<Ints >(n); v_assign<S01 >(n); v_assign<S10 >(n); v_assign<S02 >(n); v_assign<S11 >(n); v_assign<Pod<7> >(n); v_assign<Pod<8> >(n); v_assign<Pod<9> >(n); v_assign<Pod<10> >(n); v_assign<Pod<11> >(n); v_assign<Pod<12> >(n); v_assign<Pod<13> >(n); v_assign<Pod<14> >(n); v_assign<Pod<15> >(n); v_assign<Pod<16> >(n); v_assign<Pod<17> >(n); v_assign<Pod<18> >(n); v_assign<Pod<19> >(n); v_assign<Pod<20> >(n); v_assign<Pod<21> >(n); v_assign<Pod<22> >(n); v_assign<Pod<23> >(n); v_assign<Pod<24> >(n); v_assign<Pod<25> >(n); v_assign<Pod<26> >(n); v_assign<Pod<27> >(n); v_assign<Pod<28> >(n); v_assign<Pod<29> >(n); v_assign<Pod<30> >(n); v_assign<Pod<31> >(n); v_assign<Pod<32> >(n); v_assign<Pod<33> >(n); v_assign<Pod<34> >(n); v_assign<Pod<35> >(n); v_assign<Pod<36> >(n); v_assign<Pod<37> >(n); v_assign<Pod<38> >(n); v_assign<Pod<39> >(n); v_assign<Pod<40> >(n); v_assign<QD00 >(n); v_assign<QS00 >(n); v_assign<QD01 >(n); v_assign<QS01 >(n); v_assign<QD02 >(n); v_assign<QS02 >(n); v_assign<QD03 >(n); v_assign<QS03 >(n); v_assign<QD10 >(n); v_assign<QS10 >(n); v_assign<QD11 >(n); v_assign<QS11 >(n); v_assign<QD12 >(n); v_assign<QS12 >(n); v_assign<QD13 >(n); v_assign<QS13 >(n); v_assign<QD20 >(n); v_assign<QS20 >(n); v_assign<QD21 >(n); v_assign<QS21 >(n); v_assign<QD22 >(n); v_assign<QS22 >(n); v_assign<QD23 >(n); v_assign<QS23 >(n); v_assign<QD30 >(n); v_assign<QS30 >(n); v_assign<QD31 >(n); v_assign<QS31 >(n); v_assign<QD32 >(n); v_assign<QS32 >(n); v_assign<QD33 >(n); v_assign<QS33 >(n); v_assign<QF01 >(n); v_assign<QF02 >(n); v_assign<QF03 >(n); v_assign<QF04 >(n); v_assign<QF11 >(n); v_assign<QF12 >(n); v_assign<QF13 >(n); v_assign<QF14 >(n); v_assign<QF21 >(n); v_assign<QF22 >(n); v_assign<QF23 >(n); v_assign<QF24 >(n); v_assign<QB00 >(n); v_assign<QT00 >(n); v_assign<QB01 >(n); v_assign<QT01 >(n); v_assign<QB02 >(n); v_assign<QT02 >(n); v_assign<QB10 >(n); v_assign<QT10 >(n); v_assign<QB11 >(n); v_assign<QT11 >(n); v_assign<QB12 >(n); v_assign<QT12 >(n); v_assign<QB20 >(n); v_assign<QT20 >(n); v_assign<QB21 >(n); v_assign<QT21 >(n); v_assign<QB22 >(n); v_assign<QT22 >(n); v_assign<QP00 >(n); v_assign<QV00 >(n); v_assign<QP01 >(n); v_assign<QV01 >(n); v_assign<QH01 >(n); v_assign<QP02 >(n); v_assign<QV02 >(n); v_assign<QH02 >(n); v_assign<QP03 >(n); v_assign<QV03 >(n); v_assign<QH03 >(n); v_assign<QP10 >(n); v_assign<QV10 >(n); v_assign<QH10 >(n); v_assign<QP11 >(n); v_assign<QV11 >(n); v_assign<QH11 >(n); v_assign<QP12 >(n); v_assign<QV12 >(n); v_assign<QH12 >(n); v_assign<QP13 >(n); v_assign<QV13 >(n); v_assign<QH13 >(n); v_assign<QP20 >(n); v_assign<QV20 >(n); v_assign<QH20 >(n); v_assign<QP21 >(n); v_assign<QV21 >(n); v_assign<QH21 >(n); v_assign<QP22 >(n); v_assign<QV22 >(n); v_assign<QH22 >(n); v_assign<QP23 >(n); v_assign<QV23 >(n); v_assign<QH23 >(n); v_assign<QP30 >(n); v_assign<QV30 >(n); v_assign<QH30 >(n); v_assign<QP31 >(n); v_assign<QV31 >(n); v_assign<QH31 >(n); v_assign<QP32 >(n); v_assign<QV32 >(n); v_assign<QH32 >(n); v_assign<QP33 >(n); v_assign<QV33 >(n); v_assign<QH33 >(n); v_assign<QX0 >(n); v_assign<QY0 >(n); v_assign<QG0 >(n); v_assign<QX1 >(n); v_assign<QY1 >(n); v_assign<QG1 >(n); v_assign<QX2 >(n); v_assign<QY2 >(n); v_assign<QG2 >(n); }
