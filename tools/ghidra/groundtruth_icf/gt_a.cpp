// Ground-truth program for the folding review, batch 3 (address-context scanner). Our own code, no game material.
// Built by build.ps1 with VC++ 2010 SP1 twice per configuration: /OPT:NOICF (every function keeps its own body) and
// /OPT:ICF (identical code folded, as in the game). The maps are the answer key; the scanner reads only the ICF exe.
// Cases (constants keep the bodies apart except where a fold is intended):
//   A  identical virtuals of unrelated classes (A1::f, B1::g), a free function and an RTTI-less class (gt_b.cpp) fold
//   B  inheritance without override, also through a secondary base at a non-zero offset (no fold)
//   C  identical override in a derived class (Base3::f3 / Der3::f3): a fold the vtables cannot show for the base name
//   D  two slots of one class with identical bodies (Base4::a4 / b4)
//   E  multiple inheritance: adjustor thunk (M6::q overrides Q1::q and Q2::q), folded with an unrelated class (U9::w)
//   F  virtual inheritance with vtordisp thunks (VD::v folded with unrelated U10::w10; VD2::v unique)
//   G  RTTI-less vtable in gt_b.cpp (/GR-): R8::r folds with A1::f
//   H  function-pointer table in data (t1, t2, freeF7)
//   I  direct-call-only folds of non-virtual helpers (helperA/helperB, H1::get/H2::get): invisible by design
//   J  unique virtual hierarchies (S0..S3, N1 with Base2 as secondary base)
//   K  trivial virtual destructors: their scalar deleting destructors fold across unrelated classes
//   L  polymorphic template instances with identical bodies (TT<int>/TT<unsigned>/TT<float>)
#include <stdio.h>
#include "gt.h"

namespace gt {
// ---- A ----
struct A1 { int x; A1() : x(1) {} virtual ~A1() {} virtual int f(); };
struct B1 { int y; B1() : y(2) {} virtual ~B1() {} virtual int g(); };
int A1::f() { return 7; }
int B1::g() { return 7; }
__declspec(noinline) int freeF7() { return 7; }
// ---- B / J ----
struct Base2 { int x; Base2() : x(3) {} virtual ~Base2() {} virtual int f2(); virtual int k2(); };
struct Der2 : Base2 { int z; Der2() : z(4) {} virtual int k2(); };
struct Der2b : Der2 { virtual int extra(); };
int Base2::f2() { return x * 13 + 1; }
int Base2::k2() { return x * 17 + 2; }
int Der2::k2() { return z * 19 + 3 + x; }
int Der2b::extra() { return z * 23 + 5; }
struct Z0 { int z0; Z0() : z0(6) {} virtual int zz(); };
int Z0::zz() { return z0 * 71 + 16; }
struct N1 : Z0, Base2 { int n; N1() : n(7) {} virtual int zz(); };   // Base2 at offset 8, f2/k2 inherited
int N1::zz() { return n * 73 + 17; }
struct S0 { int s; S0() : s(8) {} virtual ~S0() {} virtual int area(); virtual int perim(); virtual int id(); };
struct S1 : S0 { virtual int area(); };
struct S2 : S1 { virtual int perim(); };
struct S3 : S0 { virtual int id(); };
int S0::area() { return s * 79 + 18; }
int S0::perim() { return s * 83 + 19; }
int S0::id() { return s * 89 + 20; }
int S1::area() { return s * 97 + 21; }
int S2::perim() { return s * 101 + 22; }
int S3::id() { return s * 103 + 23; }
// ---- C ----
struct Base3 { virtual int f3(); virtual int h3(); };
struct Der3 : Base3 { virtual int f3(); };
int Base3::f3() { return 33; }
int Der3::f3() { return 33; }
int Base3::h3() { return 34; }
// ---- D ----
struct Base4 { virtual int a4(); virtual int b4(); };
int Base4::a4() { return 44; }
int Base4::b4() { return 44; }
// ---- E ----
struct Q1 { int q1v; Q1() : q1v(9) {} virtual int q(); };
struct Q2 { int q2v; Q2() : q2v(10) {} virtual int q(); virtual int q2only(); };
struct M6 : Q1, Q2 { int m; M6() : m(11) {} virtual int q(); };
struct M7 : Q1, Q2 { int m7; M7() : m7(12) {} virtual int q2only(); };
int Q1::q() { return q1v * 29 + 7; }
int Q2::q() { return q2v * 31 + 8; }
int Q2::q2only() { return q2v * 37 + 9; }
int M6::q() { return m * 41 + 10; }
int M7::q2only() { return m7 * 107 + 24; }
struct U9 { int a, b, c, m; U9() : a(1), b(2), c(3), m(13) {} virtual int w(); };   // m at +0x10 as in M6
int U9::w() { return m * 41 + 10; }
// ---- F ----
struct VB { int vb; VB() : vb(14) {} virtual int v(); };
struct VD : virtual VB { int vd; VD(); virtual int v(); };
struct VD2 : virtual VB { int vd2; VD2(); virtual int v(); };
struct U10 { virtual int w10(); };
VD::VD() : vd(15) {}
VD2::VD2() : vd2(16) {}
int VB::v() { return vb * 43 + 11; }
int VD::v() { return 55; }
int VD2::v() { return vd2 * 47 + 12; }
int U10::w10() { return 55; }
// ---- H ----
static int t1() { return 53; }
static int t2() { return 59; }
typedef int (*FP)();
FP g_table[] = { t1, t2, freeF7 };
// ---- I ----
__declspec(noinline) int helperA(int v) { return v * 61 + 15; }
__declspec(noinline) int helperB(int v) { return v * 61 + 15; }
struct H1 { int a; __declspec(noinline) int get() const; };
struct H2 { int b; __declspec(noinline) int get() const; };
int H1::get() const { return a * 67; }
int H2::get() const { return b * 67; }
// ---- L ----
template <class T> struct TT { virtual int t() { return (int)sizeof(T) * 1000 + 9; } };

int run(int sel) {
    int r = 0;
    A1* a = new A1; B1* b = new B1; r += a->f() + b->g() + freeF7(); delete a; delete b;
    Base2* b2[4] = { new Base2, new Der2, new Der2b, new N1 };
    for (int i = 0; i < 4; ++i) { r += b2[i]->f2() + b2[i]->k2(); }
    r += static_cast<Der2b*>(b2[2])->extra() + static_cast<N1*>(b2[3])->zz();
    Z0* z = new Z0; r += z->zz(); delete z;
    for (int i = 0; i < 4; ++i) delete b2[i];
    S0* s[4] = { new S0, new S1, new S2, new S3 };
    for (int i = 0; i < 4; ++i) { r += s[i]->area() + s[i]->perim() + s[i]->id(); delete s[i]; }
    Base3* b3[2] = { new Base3, new Der3 }; for (int i = 0; i < 2; ++i) r += b3[i]->f3() + b3[i]->h3();
    Base4* b4 = new Base4; r += b4->a4() + b4->b4();
    M6* m6 = new M6; Q1* q1 = m6; Q2* q2 = m6; r += q1->q() + q2->q() + q2->q2only();
    M7* m7 = new M7; Q2* q27 = m7; r += q27->q2only() + static_cast<Q1*>(m7)->q();
    Q1* q1b = new Q1; Q2* q2b = new Q2; r += q1b->q() + q2b->q();
    U9* u9 = new U9; r += u9->w();
    VB* vbs[3] = { new VB, new VD, new VD2 }; for (int i = 0; i < 3; ++i) r += vbs[i]->v();
    U10* u10 = new U10; r += u10->w10();
    r += g_table[sel % 3]() + g_table[(sel + 1) % 3]();
    H1 h1 = { sel }; H2 h2 = { sel + 1 }; r += helperA(sel) + helperB(sel + 2) + h1.get() + h2.get();
    TT<int>* ti = new TT<int>; TT<unsigned>* tu = new TT<unsigned>; TT<float>* tf = new TT<float>;
    r += ti->t() + tu->t() + tf->t();
    r += useRttiless(sel);
    return r;
}
}  // namespace gt

int main(int argc, char**) { printf("%d\n", gt::run(argc)); return 0; }
