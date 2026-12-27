// flags: /GS-
// Function objects of a binding to Lua: made from a function, and asked for their signature.
#include "binding.h"
template<class A> struct TypeName { static const char* get(); };
template<> const char* TypeName<int>::get() { return "int"; }
template<> const char* TypeName<bool>::get() { return "bool"; }
template<> const char* TypeName<float>::get() { return "number"; }
template<class A, int Left> struct Rest { static KEEP void add(State* s)
{
    far_push(s, ","); far_push(s, TypeName<A>::get()); far_push(s, " "); far_join(s, 2); far_join(s, 2 + Left);
} };
template<class R, class A, class B>
KEEP void format_signature(State* s, const char* function, Signature<R, A, B>)
{
    far_push(s, TypeName<R>::get()); far_push(s, "*"); far_join(s, 2); far_push(s, " "); far_join(s, 2);
    far_push(s, " "); far_push(s, function); far_push(s, "(");
    Rest<A, sizeof(B)>::add(s);
    far_push(s, " "); far_join(s, 2); far_push(s, ")"); far_join(s, 6);
}
struct Policies {};
template<class F, class S> struct FunctionOf : Function {
    F f; Policies policies;
    FunctionOf(F g, Policies p) : Function(&FunctionOf::enter), f(g), policies(p) {}
    static int enter(State* s) { g_pointer = s; return g_isink; }
    virtual int call(State* s, int n) const { g_pointer = s; g_pointer = (void*)f; return n; }
    virtual void format(State* s, const char* name) const { format_signature(s, name, S()); }
};
template<class F, class S> KEEP Object make_function(State* s, F f, S)
{
    return make_aux(s, new FunctionOf<F, S>(f, Policies()));
}
template<class F, class S> KEEP Object make_function_2(State* s, F f) { return make_aux(s, new FunctionOf<F, S>(f, Policies())); }
template Object make_function<int (*)(int, int), Signature<int, int, int> >(State*, int (*)(int, int), Signature<int, int, int>);
template Object make_function_2<int (*)(int, int), Signature<int, int, int> >(State*, int (*)(int, int));
template Object make_function<bool (*)(int, float), Signature<bool, int, float> >(State*, bool (*)(int, float), Signature<bool, int, float>);
template Object make_function_2<bool (*)(int, float), Signature<bool, int, float> >(State*, bool (*)(int, float));
template Object make_function<int (*)(bool, bool), Signature<int, bool, bool> >(State*, int (*)(bool, bool), Signature<int, bool, bool>);
template Object make_function_2<int (*)(bool, bool), Signature<int, bool, bool> >(State*, int (*)(bool, bool));
template Object make_function<float (*)(float, int), Signature<float, float, int> >(State*, float (*)(float, int), Signature<float, float, int>);
template Object make_function_2<float (*)(float, int), Signature<float, float, int> >(State*, float (*)(float, int));
