// flags: /GS /EHsc
// Clean-up code of functions that hold strings and containers.
#include "two.h"
#include <list>
#include <map>
#include <vector>
void far_text(const std::string& s, void* p);
template<int N> KEEP void hold(const char* t) { char pad[N * 4]; std::string s(t); far_text(s, pad); }
template<> KEEP void hold<0>(const char* t) { std::string s(t); far_text(s, 0); }
template<int N> KEEP void hold_two(const char* t)
{
    char pad[N * 4]; std::string s(t); far_text(s, pad); std::string u(s); far_text(u, pad);
}
template<int N> struct Item { std::string s; int pad[N]; };
template<int N> KEEP void contain(int k)
{
    static std::list<Item<N> > l; static std::map<int, Item<N> > m; static std::vector<Item<N> > v;
    Item<N> i; far_text(i.s, &i); l.push_back(i); m[k] = i; v.push_back(i); g_isink = m.size() + v.size();
}
struct Plain { int a, b, c; }; struct Fat { std::string s, t; int k; }; void far_plain(void* p);
template<class T> KEEP void more_containers(int k)
{
    static std::list<T> l; static std::map<std::string, T> m; static std::vector<T> v; static std::vector<std::vector<T> > w;
    T i; far_plain(&i); l.push_back(i); m["a"] = i; v.insert(v.begin(), i); v.resize(k, i); w.push_back(v); w.insert(w.begin(), v); g_isink = v.size() + w.size();
}
KEEP void again(int k) { try { far_plain(&k); } catch (...) { throw; } }
template<int N> struct Row : Row<N - 1> { int v; }; template<> struct Row<0> { int v0; };
struct Cleaner { int a; ~Cleaner() { far_plain(this); } };
template<int N> KEEP int clean(int k) { Row<N> r; Cleaner c; c.a = k; far_plain(&r); return r.v0 + c.a; }
template<int N> KEEP int clean_double(int k) { Row<N> r; double d = k; Cleaner c; c.a = k; far_plain(&d); far_plain(&r); return r.v0 + (int)d; }
#define C(n) clean<n>, clean<n + 1>, clean<n + 2>, clean<n + 3>, clean<n + 4>, clean<n + 5>, clean<n + 6>, clean<n + 7>
#define D(n) clean_double<n>, clean_double<n + 1>, clean_double<n + 2>, clean_double<n + 3>, clean_double<n + 4>, clean_double<n + 5>
void (* volatile k_more[])(int) = { more_containers<Plain>, more_containers<Fat>, more_containers<int>, more_containers<std::string>, again };
int (* volatile k_clean[])(int) = { C(1), C(9), C(17), D(1), D(7), D(13) };
#define H(n) hold<n>, hold<n + 1>, hold<n + 2>, hold<n + 3>, hold<n + 4>, hold<n + 5>, hold<n + 6>, hold<n + 7>
void (* volatile k_hold[])(const char*) = { H(0), H(8), H(16), H(24), H(32), H(40), H(48), H(56),
    hold_two<1>, hold_two<2>, hold_two<3>, hold_two<4>, hold_two<5>, hold_two<6> };
void (* volatile k_contain[])(int) = { contain<1>, contain<2>, contain<3> };
