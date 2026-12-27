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
void (* volatile k_v[])(int) = { v_many<char >,
    v_many<bool >,
    v_many<short >,
    v_many<H1 >,
    v_many<H3 >,
    v_many<B2 >,
    v_many<B3 >,
    v_many<B5 >,
    v_many<B6 >,
    v_many<B10 >,
    v_many<double >,
    v_many<__int64 >,
    v_many<int >,
    v_many<void* >,
    v_many<float >,
    v_many<bool >,
    v_many<Counted >,
    v_many<Shared >,
    v_many<std::string >,
    v_many<Id8 >,
    v_many<Pod<2> >,
    v_many<Pod<3> >,
    v_many<Pod<4> >,
    v_many<Pod<5> >,
    v_many<Pod<6> >,
    v_many<Ints >,
    v_many<S01 >,
    v_many<S10 >,
    v_many<S02 >,
    v_many<S11 >,
    v_many<Pod<7> >,
    v_many<Pod<8> >,
    v_many<Pod<9> >,
    v_many<Pod<10> >,
    v_many<Pod<11> >,
    v_many<Pod<12> >,
    v_many<Pod<13> >,
    v_many<Pod<14> >,
    v_many<Pod<15> >,
    v_many<Pod<16> >,
    v_many<Pod<17> >,
    v_many<Pod<18> >,
    v_many<Pod<19> >,
    v_many<Pod<20> >,
    v_many<Pod<21> >,
    v_many<Pod<22> >,
    v_many<Pod<23> >,
    v_many<Pod<24> >,
    v_many<Pod<25> >,
    v_many<Pod<26> >,
    v_many<Pod<27> >,
    v_many<Pod<28> >,
    v_many<Pod<29> >,
    v_many<Pod<30> >,
    v_many<Pod<31> >,
    v_many<Pod<32> >,
    v_many<Pod<33> >,
    v_many<Pod<34> >,
    v_many<Pod<35> >,
    v_many<Pod<36> >,
    v_many<Pod<37> >,
    v_many<Pod<38> >,
    v_many<Pod<39> >,
    v_many<Pod<40> >,
    v_many<QD00 >,
    v_many<QS00 >,
    v_many<QD01 >,
    v_many<QS01 >,
    v_many<QD02 >,
    v_many<QS02 >,
    v_many<QD03 >,
    v_many<QS03 >,
    v_many<QD10 >,
    v_many<QS10 >,
    v_many<QD11 >,
    v_many<QS11 >,
    v_many<QD12 >,
    v_many<QS12 >,
    v_many<QD13 >,
    v_many<QS13 >,
    v_many<QD20 >,
    v_many<QS20 >,
    v_many<QD21 >,
    v_many<QS21 >,
    v_many<QD22 >,
    v_many<QS22 >,
    v_many<QD23 >,
    v_many<QS23 >,
    v_many<QD30 >,
    v_many<QS30 >,
    v_many<QD31 >,
    v_many<QS31 >,
    v_many<QD32 >,
    v_many<QS32 >,
    v_many<QD33 >,
    v_many<QS33 >,
    v_many<QF01 >,
    v_many<QF02 >,
    v_many<QF03 >,
    v_many<QF04 >,
    v_many<QF11 >,
    v_many<QF12 >,
    v_many<QF13 >,
    v_many<QF14 >,
    v_many<QF21 >,
    v_many<QF22 >,
    v_many<QF23 >,
    v_many<QF24 >,
    v_many<QB00 >,
    v_many<QT00 >,
    v_many<QB01 >,
    v_many<QT01 >,
    v_many<QB02 >,
    v_many<QT02 >,
    v_many<QB10 >,
    v_many<QT10 >,
    v_many<QB11 >,
    v_many<QT11 >,
    v_many<QB12 >,
    v_many<QT12 >,
    v_many<QB20 >,
    v_many<QT20 >,
    v_many<QB21 >,
    v_many<QT21 >,
    v_many<QB22 >,
    v_many<QT22 >,
    v_many<QP00 >,
    v_many<QV00 >,
    v_many<QP01 >,
    v_many<QV01 >,
    v_many<QH01 >,
    v_many<QP02 >,
    v_many<QV02 >,
    v_many<QH02 >,
    v_many<QP03 >,
    v_many<QV03 >,
    v_many<QH03 >,
    v_many<QP10 >,
    v_many<QV10 >,
    v_many<QH10 >,
    v_many<QP11 >,
    v_many<QV11 >,
    v_many<QH11 >,
    v_many<QP12 >,
    v_many<QV12 >,
    v_many<QH12 >,
    v_many<QP13 >,
    v_many<QV13 >,
    v_many<QH13 >,
    v_many<QP20 >,
    v_many<QV20 >,
    v_many<QH20 >,
    v_many<QP21 >,
    v_many<QV21 >,
    v_many<QH21 >,
    v_many<QP22 >,
    v_many<QV22 >,
    v_many<QH22 >,
    v_many<QP23 >,
    v_many<QV23 >,
    v_many<QH23 >,
    v_many<QP30 >,
    v_many<QV30 >,
    v_many<QH30 >,
    v_many<QP31 >,
    v_many<QV31 >,
    v_many<QH31 >,
    v_many<QP32 >,
    v_many<QV32 >,
    v_many<QH32 >,
    v_many<QP33 >,
    v_many<QV33 >,
    v_many<QH33 >,
    v_many<QX0 >,
    v_many<QY0 >,
    v_many<QG0 >,
    v_many<QX1 >,
    v_many<QY1 >,
    v_many<QG1 >,
    v_many<QX2 >,
    v_many<QY2 >,
    v_many<QG2 > };
KEEP void vector_users(int n) { v_many<char >(n); v_many<bool >(n); v_many<short >(n); v_many<H1 >(n); v_many<H3 >(n); v_many<B2 >(n); v_many<B3 >(n); v_many<B5 >(n); v_many<B6 >(n); v_many<B10 >(n); v_many<double >(n); v_many<__int64 >(n); v_many<int >(n); v_many<void* >(n); v_many<float >(n); v_many<bool >(n); v_many<Counted >(n); v_many<Shared >(n); v_many<std::string >(n); v_many<Id8 >(n); v_many<Pod<2> >(n); v_many<Pod<3> >(n); v_many<Pod<4> >(n); v_many<Pod<5> >(n); v_many<Pod<6> >(n); v_many<Ints >(n); v_many<S01 >(n); v_many<S10 >(n); v_many<S02 >(n); v_many<S11 >(n); v_many<Pod<7> >(n); v_many<Pod<8> >(n); v_many<Pod<9> >(n); v_many<Pod<10> >(n); v_many<Pod<11> >(n); v_many<Pod<12> >(n); v_many<Pod<13> >(n); v_many<Pod<14> >(n); v_many<Pod<15> >(n); v_many<Pod<16> >(n); v_many<Pod<17> >(n); v_many<Pod<18> >(n); v_many<Pod<19> >(n); v_many<Pod<20> >(n); v_many<Pod<21> >(n); v_many<Pod<22> >(n); v_many<Pod<23> >(n); v_many<Pod<24> >(n); v_many<Pod<25> >(n); v_many<Pod<26> >(n); v_many<Pod<27> >(n); v_many<Pod<28> >(n); v_many<Pod<29> >(n); v_many<Pod<30> >(n); v_many<Pod<31> >(n); v_many<Pod<32> >(n); v_many<Pod<33> >(n); v_many<Pod<34> >(n); v_many<Pod<35> >(n); v_many<Pod<36> >(n); v_many<Pod<37> >(n); v_many<Pod<38> >(n); v_many<Pod<39> >(n); v_many<Pod<40> >(n); v_many<QD00 >(n); v_many<QS00 >(n); v_many<QD01 >(n); v_many<QS01 >(n); v_many<QD02 >(n); v_many<QS02 >(n); v_many<QD03 >(n); v_many<QS03 >(n); v_many<QD10 >(n); v_many<QS10 >(n); v_many<QD11 >(n); v_many<QS11 >(n); v_many<QD12 >(n); v_many<QS12 >(n); v_many<QD13 >(n); v_many<QS13 >(n); v_many<QD20 >(n); v_many<QS20 >(n); v_many<QD21 >(n); v_many<QS21 >(n); v_many<QD22 >(n); v_many<QS22 >(n); v_many<QD23 >(n); v_many<QS23 >(n); v_many<QD30 >(n); v_many<QS30 >(n); v_many<QD31 >(n); v_many<QS31 >(n); v_many<QD32 >(n); v_many<QS32 >(n); v_many<QD33 >(n); v_many<QS33 >(n); v_many<QF01 >(n); v_many<QF02 >(n); v_many<QF03 >(n); v_many<QF04 >(n); v_many<QF11 >(n); v_many<QF12 >(n); v_many<QF13 >(n); v_many<QF14 >(n); v_many<QF21 >(n); v_many<QF22 >(n); v_many<QF23 >(n); v_many<QF24 >(n); v_many<QB00 >(n); v_many<QT00 >(n); v_many<QB01 >(n); v_many<QT01 >(n); v_many<QB02 >(n); v_many<QT02 >(n); v_many<QB10 >(n); v_many<QT10 >(n); v_many<QB11 >(n); v_many<QT11 >(n); v_many<QB12 >(n); v_many<QT12 >(n); v_many<QB20 >(n); v_many<QT20 >(n); v_many<QB21 >(n); v_many<QT21 >(n); v_many<QB22 >(n); v_many<QT22 >(n); v_many<QP00 >(n); v_many<QV00 >(n); v_many<QP01 >(n); v_many<QV01 >(n); v_many<QH01 >(n); v_many<QP02 >(n); v_many<QV02 >(n); v_many<QH02 >(n); v_many<QP03 >(n); v_many<QV03 >(n); v_many<QH03 >(n); v_many<QP10 >(n); v_many<QV10 >(n); v_many<QH10 >(n); v_many<QP11 >(n); v_many<QV11 >(n); v_many<QH11 >(n); v_many<QP12 >(n); v_many<QV12 >(n); v_many<QH12 >(n); v_many<QP13 >(n); v_many<QV13 >(n); v_many<QH13 >(n); v_many<QP20 >(n); v_many<QV20 >(n); v_many<QH20 >(n); v_many<QP21 >(n); v_many<QV21 >(n); v_many<QH21 >(n); v_many<QP22 >(n); v_many<QV22 >(n); v_many<QH22 >(n); v_many<QP23 >(n); v_many<QV23 >(n); v_many<QH23 >(n); v_many<QP30 >(n); v_many<QV30 >(n); v_many<QH30 >(n); v_many<QP31 >(n); v_many<QV31 >(n); v_many<QH31 >(n); v_many<QP32 >(n); v_many<QV32 >(n); v_many<QH32 >(n); v_many<QP33 >(n); v_many<QV33 >(n); v_many<QH33 >(n); v_many<QX0 >(n); v_many<QY0 >(n); v_many<QG0 >(n); v_many<QX1 >(n); v_many<QY1 >(n); v_many<QG1 >(n); v_many<QX2 >(n); v_many<QY2 >(n); v_many<QG2 >(n); }
