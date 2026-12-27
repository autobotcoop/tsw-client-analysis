// flags: /GS /EHsc
// Puts a function object on the Lua stack; exceptions on, as the frame of the client shows.
#include "binding.h"
struct Rest { State* s; int n; ~Rest() { far_join(s, n); } };
struct Pop { State* s; int n; Pop(State* q, int k) : s(q), n(k) {} ~Pop() { far_top(s, -n - 1); } };
int g_tag;
KEEP void push_meta(State* s) { far_light(s, &g_tag); far_meta(s, -10000); }
KEEP Object make_aux(State* s, Function* f)
{
    void* box = far_box(s, 4); push_meta(s); *(Function**)box = f; far_meta(s, -2);
    far_light(s, &g_tag); far_closure(s, f->entry, 2);
    Pop pop(s, 1); return Object(From(s, -1));
}
template<class R, class A, class B> R bound(A a, B b) { g_isink = (int)a + (int)b; return (R)(g_isink != 0); }
template<class R, class A, class B> KEEP void bind_one(State* s)
{
    typedef R (*F)(A, B); typedef Signature<R, A, B> S; Rest rest; rest.s = s; rest.n = 1;
    Object a = make_function(s, (F)&bound<R, A, B>, S()); g_isink = a.ref.index;
    Object b = make_function((State*)g_pointer, (F)0, S()); g_isink = b.ref.index; g_pointer = b.ref.state;
    Object c = make_function_2<F, S>(s, (F)&bound<R, A, B>); g_isink = c.ref.index;
    Object d = make_function_2<F, S>((State*)g_pointer, (F)0); g_isink = d.ref.index; g_pointer = d.ref.state;
}
void (* volatile k_bind[])(State*) = { bind_one<int, int, int>, bind_one<bool, int, float>, bind_one<int, bool, bool>, bind_one<float, float, int> };
