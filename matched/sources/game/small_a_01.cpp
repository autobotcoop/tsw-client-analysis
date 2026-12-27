// flags: /GS /EHa
#include "two.h"
#include <string>
void far_away(void* a, double* d); void far_text(const std::string& s, void* p);
struct Freed { virtual ~Freed(); int a; }; KEEP Freed::~Freed() { g_isink = a; }
struct Auto { Freed* p; Auto(Freed* q) : p(q) {} KEEP ~Auto() { delete p; } };
struct Wide { std::wstring a; int n; };
extern "C" __declspec(dllimport) void __stdcall DeleteCriticalSection(void*); extern "C" __declspec(dllimport) void __stdcall InitializeCriticalSection(void*);
struct Section { int data[6]; Section() { InitializeCriticalSection(data); } ~Section() { DeleteCriticalSection(data); } };
struct LockBox { int f0; Section* p; int f8; LockBox() : p(new Section) {} KEEP ~LockBox() { delete p; p = 0; } };
LockBox g_box_1, g_box_2;
struct Noted { int a, b, c; std::string s; Noted(int n) : a(n), b(0), c(0) {} KEEP ~Noted() {} };
KEEP void work_1() { Auto a((Freed*)g_pointer); far_away(&a, 0); Auto b((Freed*)g_pointer); far_away(&b, 0); far_away(&g_box_1, 0); far_away(&g_box_2, 0); }
KEEP void work_2(const wchar_t* t) { std::wstring a(t); far_away(&a, 0); std::wstring b(t); far_away(&b, 0); Wide w; far_away(&w, 0); }
KEEP void work_3() { Noted a(1); far_away(&a, 0); Noted b(2); far_text(b.s, &a); }
KEEP void work_4(const wchar_t* t) { std::wstring a(t), b(t), c; c = a + b; far_away(&c, 0); a += t; far_away(&a, 0); }
void (* volatile k_work[])() = { work_1, work_3 }; void (* volatile k_work_w[])(const wchar_t*) = { work_2, work_4 };
