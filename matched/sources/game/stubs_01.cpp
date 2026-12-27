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
struct Value; struct String { Text* p; ~String() {} }; struct One { int a; }; struct Two { int b; };
struct Both : One, Two {
    void m0(void* r); void m1(void* r, unsigned c, void* v); void n0(double& r); void b0(bool& r);
    void n1(void* r, double a); void b1(void* r, bool a); void s0(String& r); void i0(int& r); void u0(unsigned& r); void i1(void* r, int a); void o1(void* r, Both* a); void v1(void* r, const Value& v);
};
void Both::m0(void* r) { g_sink = r; } void Both::m1(void* r, unsigned c, void* v) { g_sink = r; g_sink = v; g_isink = c; }
void Both::n0(double& r) { r = a; } void Both::b0(bool& r) { r = a != 0; }
void Both::n1(void* r, double x) { g_sink = r; g_isink = (int)x; }
void Both::b1(void* r, bool x) { g_sink = r; g_isink = x; } void Both::s0(String& r) { g_sink = &r; }
double g_nan; double not_a_number() { return g_nan; }
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Texts; struct Value { int flags, extra; double n; ~Value() { if ((char)(flags & 0x1f) > 9) weak(); } void weak(); void strong(); Check number(double& out) const; Check whole(int& out) const; bool truth() const; void set(const String& s); };
Check Value::number(double& out) const { out = n; return Check(true); }
bool Value::truth() const { return n != 0; } void Value::set(const String& s) { g_sink = &s; }
void Value::weak() { g_sink = this; } void Value::strong() { g_isink = flags; }
Value __cdecl nothing(Texts* t) { Value v; v.flags = g_isink; v.n = 0; g_sink = t; return v; }
void Both::i0(int& r) { r = a; } void Both::u0(unsigned& r) { r = b; } void Both::i1(void* r, int x) { g_sink = r; g_isink = x; }
Check Value::whole(int& out) const { out = (int)n; return Check(true); }
void Both::o1(void* r, Both* x) { g_sink = r; g_sink = x; } void Both::v1(void* r, const Value& v) { g_sink = r; g_sink = &v; }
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
void far_plain(void* p) { g_sink = p; }
struct Target; int far_id(Target* t) { g_sink = t; return g_isink; }
struct State; void far_push(State* s, const char* t) { g_sink = s; g_sink = t; }
void far_join(State* s, int n) { g_sink = s; g_isink = n; }
void* far_box(State* s, unsigned size) { g_sink = s; return malloc(size); } void far_meta(State* s, int at) { g_sink = s; g_isink = at; }
void far_light(State* s, void* p) { g_sink = s; g_sink = p; } void far_closure(State* s, int (*f)(State*), int n) { g_sink = s; g_sink = f; g_isink = n; }
void far_copy(State* s, int at) { g_sink = s; g_isink = at; } int far_ref(State* s, int t) { g_sink = s; return g_isink + t; }
void far_top(State* s, int at) { g_sink = s; g_isink = at; } void far_unref(State* s, int t, int r) { g_sink = s; g_isink = t + r; }
