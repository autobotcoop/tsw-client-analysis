// flags: /GS /EHs
// Error categories as Boost.System has them in a header: the objects are local to inline functions.
#include <string>
extern volatile int g_isink; extern void* volatile g_pointer;
struct Category2 {
    virtual ~Category2() {} virtual const char* name() const = 0; virtual std::string message(int n) const = 0;
    virtual int condition(int n) const { return n; } virtual bool same(int a, int b) const { return a == b; } virtual bool like(int a, int b) const { return a != b; }
};
struct System2 : Category2 { System2() {} const char* name() const { return "system"; } std::string message(int n) const { return n ? "bad" : "good"; } };
struct Generic2 : Category2 { Generic2() {} const char* name() const { return "generic"; } std::string message(int n) const { return n ? "no" : "yes"; } int condition(int n) const { return n + 1; } };
inline const Category2& system2() { static const System2 one; return one; }
inline const Category2& generic2() { static const Generic2 one; return one; }
struct Code { int value; const Category2* from; Code(int n, const Category2& c) : value(n), from(&c) {} };
__declspec(noinline) Code make_code(int n) { return Code(n, generic2()); }
__declspec(noinline) Code make_code_2(int n) { return Code(n, system2()); }
static const Category2& g_a = system2(); static const Category2& g_b = system2(); static const Category2& g_c = generic2();
void use_codes(int n) { Code a = make_code(n), b = make_code_2(n + 1); g_isink = a.value + b.value; g_pointer = (void*)a.from; g_pointer = (void*)b.from; g_pointer = (void*)&g_a; g_pointer = (void*)&g_b; g_pointer = (void*)&g_c; }
void (* volatile k_codes)(int) = use_codes;
