// flags: /GS /EHsc plain
#include <string>
extern volatile int g_isink; extern void* volatile g_pointer; void far_away(void* a, double* d); void far_text(const std::string& s, void* p);
namespace plain {
struct Lowest { virtual ~Lowest(); int a; }; struct Middle : Lowest { virtual ~Middle(); int b; }; struct Upper : Middle { Upper(int n); virtual ~Upper(); std::string s; };
extern "C" __declspec(dllimport) void __stdcall DeleteCriticalSection(void*); extern "C" __declspec(dllimport) void __stdcall InitializeCriticalSection(void*);
struct Section { int data[6]; Section() { InitializeCriticalSection(data); } ~Section() { DeleteCriticalSection(data); } };
struct LockBox { int f0; Section* p; int f8; LockBox() : p(new Section) {} __declspec(noinline) ~LockBox() { delete p; p = 0; } };
LockBox g_box_1, g_box_2;
void wide(const wchar_t* t) { std::wstring a(t), b(t); far_away(&a, 0); far_away(&b, 0); a += b; far_away(&a, 0); }
void (* volatile k_plain_wide)(const wchar_t*) = wide;
struct Said { int a, b, c; std::string s; ~Said(); }; __declspec(noinline) Said::~Said() {}
__declspec(noinline) Middle::~Middle() {}
Upper::Upper(int n) { far_away(this, 0); std::string t("t"); far_text(t, this); } Upper::~Upper() { far_away(this, 0); }
void work() { Said a; far_away(&a, 0); Said b; far_text(b.s, &a); Upper u(1); far_away(&u, 0); }
void (* volatile k_plain_work)() = work;
}
