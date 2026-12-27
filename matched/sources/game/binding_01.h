#pragma once
#include "two.h"
struct State; void far_push(State* s, const char* t); void far_join(State* s, int n);
struct Handle { State* state; int index; Handle() : state(0), index(-2) {} };
void* far_box(State* s, unsigned size); void far_meta(State* s, int at); void far_light(State* s, void* p);
void far_closure(State* s, int (*f)(State*), int n); void far_copy(State* s, int at); int far_ref(State* s, int table);
void far_top(State* s, int at); void far_unref(State* s, int table, int ref);
struct From { State* state; int at; From(State* s, int i) : state(s), at(i) {} };
struct Ref { State* state; int index;
    Ref(From f) : state(f.state), index(-2) { far_copy(f.state, f.at); index = far_ref(f.state, -10000); }
    Ref(const Ref& o) : state(o.state), index(-2) { if (state) { far_copy(state, o.index); index = far_ref(state, -10000); } }
    ~Ref() { if (state && index != -2) far_unref(state, -10000, index); } };
struct Object { Ref ref; Object(From f) : ref(f) {} };
struct Function {
    int (*entry)(State*); std::string name; Function* next; Handle keep;
    Function(int (*e)(State*)) : entry(e), next(0) {}
    virtual ~Function() {}
    virtual int call(State* s, int n) const = 0;
    virtual void format(State* s, const char* name) const = 0;
};
Object make_aux(State* s, Function* f);
template<class R, class A, class B> struct Signature {};
template<class F, class S> Object make_function(State* s, F f, S);
template<class F, class S> Object make_function_2(State* s, F f);
