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
void (* volatile k_m[])(int) = { m_index<std::string, QD00 >,
    m_index<std::string, QS00 >,
    m_index<std::string, QD01 >,
    m_index<std::string, QS01 >,
    m_index<std::string, QD02 >,
    m_index<std::string, QS02 >,
    m_index<std::string, QD03 >,
    m_index<std::string, QS03 >,
    m_index<std::string, QD10 >,
    m_index<std::string, QS10 >,
    m_index<std::string, QD11 >,
    m_index<std::string, QS11 >,
    m_index<std::string, QD12 >,
    m_index<std::string, QS12 >,
    m_index<std::string, QD13 >,
    m_index<std::string, QS13 >,
    m_index<std::string, QD20 >,
    m_index<std::string, QS20 >,
    m_index<std::string, QD21 >,
    m_index<std::string, QS21 >,
    m_index<std::string, QD22 >,
    m_index<std::string, QS22 >,
    m_index<std::string, QD23 >,
    m_index<std::string, QS23 >,
    m_index<std::string, QD30 >,
    m_index<std::string, QS30 >,
    m_index<std::string, QD31 >,
    m_index<std::string, QS31 >,
    m_index<std::string, QD32 >,
    m_index<std::string, QS32 >,
    m_index<std::string, QD33 >,
    m_index<std::string, QS33 >,
    m_index<std::string, QF01 >,
    m_index<std::string, QF02 >,
    m_index<std::string, QF03 >,
    m_index<std::string, QF04 >,
    m_index<std::string, QF11 >,
    m_index<std::string, QF12 >,
    m_index<std::string, QF13 >,
    m_index<std::string, QF14 >,
    m_index<Id8, QD00 >,
    m_index<Id8, QS00 >,
    m_index<Id8, QD01 >,
    m_index<Id8, QS01 >,
    m_index<Id8, QD02 >,
    m_index<Id8, QS02 >,
    m_index<Id8, QD03 >,
    m_index<Id8, QS03 >,
    m_index<Id8, QD10 >,
    m_index<Id8, QS10 >,
    m_index<Id8, QD11 >,
    m_index<Id8, QS11 >,
    m_index<Id8, QD12 >,
    m_index<Id8, QS12 >,
    m_index<Id8, QD13 >,
    m_index<Id8, QS13 >,
    m_index<Id8, QD20 >,
    m_index<Id8, QS20 >,
    m_index<Id8, QD21 >,
    m_index<Id8, QS21 >,
    m_index<Id8, QD22 >,
    m_index<Id8, QS22 >,
    m_index<Id8, QD23 >,
    m_index<Id8, QS23 >,
    m_index<Id8, QD30 >,
    m_index<Id8, QS30 >,
    m_index<Id8, QD31 >,
    m_index<Id8, QS31 >,
    m_index<Id8, QD32 >,
    m_index<Id8, QS32 >,
    m_index<Id8, QD33 >,
    m_index<Id8, QS33 >,
    m_index<Id8, QF01 >,
    m_index<Id8, QF02 >,
    m_index<Id8, QF03 >,
    m_index<Id8, QF04 >,
    m_index<Id8, QF11 >,
    m_index<Id8, QF12 >,
    m_index<Id8, QF13 >,
    m_index<Id8, QF14 > };
KEEP void vector_users(int n) { m_index<std::string, QD00 >(n); m_index<std::string, QS00 >(n); m_index<std::string, QD01 >(n); m_index<std::string, QS01 >(n); m_index<std::string, QD02 >(n); m_index<std::string, QS02 >(n); m_index<std::string, QD03 >(n); m_index<std::string, QS03 >(n); m_index<std::string, QD10 >(n); m_index<std::string, QS10 >(n); m_index<std::string, QD11 >(n); m_index<std::string, QS11 >(n); m_index<std::string, QD12 >(n); m_index<std::string, QS12 >(n); m_index<std::string, QD13 >(n); m_index<std::string, QS13 >(n); m_index<std::string, QD20 >(n); m_index<std::string, QS20 >(n); m_index<std::string, QD21 >(n); m_index<std::string, QS21 >(n); m_index<std::string, QD22 >(n); m_index<std::string, QS22 >(n); m_index<std::string, QD23 >(n); m_index<std::string, QS23 >(n); m_index<std::string, QD30 >(n); m_index<std::string, QS30 >(n); m_index<std::string, QD31 >(n); m_index<std::string, QS31 >(n); m_index<std::string, QD32 >(n); m_index<std::string, QS32 >(n); m_index<std::string, QD33 >(n); m_index<std::string, QS33 >(n); m_index<std::string, QF01 >(n); m_index<std::string, QF02 >(n); m_index<std::string, QF03 >(n); m_index<std::string, QF04 >(n); m_index<std::string, QF11 >(n); m_index<std::string, QF12 >(n); m_index<std::string, QF13 >(n); m_index<std::string, QF14 >(n); m_index<Id8, QD00 >(n); m_index<Id8, QS00 >(n); m_index<Id8, QD01 >(n); m_index<Id8, QS01 >(n); m_index<Id8, QD02 >(n); m_index<Id8, QS02 >(n); m_index<Id8, QD03 >(n); m_index<Id8, QS03 >(n); m_index<Id8, QD10 >(n); m_index<Id8, QS10 >(n); m_index<Id8, QD11 >(n); m_index<Id8, QS11 >(n); m_index<Id8, QD12 >(n); m_index<Id8, QS12 >(n); m_index<Id8, QD13 >(n); m_index<Id8, QS13 >(n); m_index<Id8, QD20 >(n); m_index<Id8, QS20 >(n); m_index<Id8, QD21 >(n); m_index<Id8, QS21 >(n); m_index<Id8, QD22 >(n); m_index<Id8, QS22 >(n); m_index<Id8, QD23 >(n); m_index<Id8, QS23 >(n); m_index<Id8, QD30 >(n); m_index<Id8, QS30 >(n); m_index<Id8, QD31 >(n); m_index<Id8, QS31 >(n); m_index<Id8, QD32 >(n); m_index<Id8, QS32 >(n); m_index<Id8, QD33 >(n); m_index<Id8, QS33 >(n); m_index<Id8, QF01 >(n); m_index<Id8, QF02 >(n); m_index<Id8, QF03 >(n); m_index<Id8, QF04 >(n); m_index<Id8, QF11 >(n); m_index<Id8, QF12 >(n); m_index<Id8, QF13 >(n); m_index<Id8, QF14 >(n); }
