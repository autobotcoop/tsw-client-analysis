// flags: /GS plain
#include <cstdlib>
#include <string>
volatile const void* g_sink; volatile int g_isink; void* volatile g_pointer; const char* volatile g_text = "x";
void* far_block(unsigned n) { return malloc(n); }
void far_free(void* p) { free(p); }
void far_away(void* a, double* d) { g_sink = a; if (d) *d += 1.0; }
void far_text(const std::string& s, void* p) { g_sink = &s; g_sink = p; }
int make_number() { return g_isink; }
struct Listener { virtual void listener_slot(); }; void Listener::listener_slot() { g_isink = 1; }
struct Outside { virtual ~Outside(); int a; }; Outside::~Outside() { g_isink = a; }
struct Text { char pad[0xc]; int count; void release(); }; void Text::release() { free(this); }
struct String { Text* p; ~String() {} }; struct One { int a; }; struct Two { int b; };
struct Both : One, Two {
    void m0(void* r); void m1(void* r, unsigned c, void* v); void n0(double& r); void b0(bool& r);
    void n1(void* r, double a); void b1(void* r, bool a); void s0(String& r);
};
void Both::m0(void* r) { g_sink = r; } void Both::m1(void* r, unsigned c, void* v) { g_sink = r; g_sink = v; g_isink = c; }
void Both::n0(double& r) { r = a; } void Both::b0(bool& r) { r = a != 0; }
void Both::n1(void* r, double x) { g_sink = r; g_isink = (int)x; }
void Both::b1(void* r, bool x) { g_sink = r; g_isink = x; } void Both::s0(String& r) { g_sink = &r; }
double g_nan; double not_a_number() { return g_nan; }
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Value { int flags, extra; double n; Check number(double& out) const; bool truth() const; void set(const String& s); };
Check Value::number(double& out) const { out = n; return Check(true); }
bool Value::truth() const { return n != 0; } void Value::set(const String& s) { g_sink = &s; }
struct Pool { void put(void* p); void* get(size_t n); }; Pool g_pool;
void Pool::put(void* p) { free(p); } void* Pool::get(size_t n) { return malloc(n); }
struct Heap; Heap* g_heap;
struct Once { volatile char done; void* lock; void run(void (*f)()); }; void Once::run(void (*f)()) { f(); done = 1; }
struct Machine; template<int Size> struct Made { char pad[Size]; Made(Machine* m); };
template<int Size> Made<Size>::Made(Machine* m) { pad[0] = pad[4] = 0; g_pointer = m; }
template struct Made<0x64>; template struct Made<0x68>; template struct Made<0x60>;
template struct Made<0x5c>; template struct Made<0x6c>; template struct Made<0x70>;
void plain_strings() { std::string s(g_text); g_pointer = new std::string(s); g_isink = s.size(); }
void (* volatile k_plain)() = plain_strings;
