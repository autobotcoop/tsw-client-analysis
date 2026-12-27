// flags: /GS
#include "two.h"
struct Connection;
struct Listener { virtual void listener_slot(); Connection* first; int pad8, padc; };
struct Listener; struct Signal { Connection* head;
    template<class T, int Count> KEEP void connect(T* owner, void (T::*m)());
    template<int Id, int Count> KEEP void connect_function(Listener* owner, void (*f)()); };
struct Connection {
    virtual ~Connection();
    virtual Connection* clone(Signal* s);
    Signal* signal; Listener* listener; int count; Connection *next, *previous, *up, *down;
    __forceinline Connection(Listener* l, Signal* s, int n)
        : signal(s), listener(l), count(n), next(0), previous(0), up(0), down(0)
    {
        if (l) {
            if (l->first) l->first->up = this;
            down = l->first;
            up = 0;
            l->first = this;
            listener = l;
        }
    }
};
KEEP Connection::~Connection() { if (signal) signal->head = next; if (up) up->down = down; }
KEEP Connection* Connection::clone(Signal*) { return 0; }
template<int Offset> struct Before { virtual void before(); char pad[Offset - 4]; };
template<int Offset> void Before<Offset>::before() { g_isink = Offset; }
struct Plain4 { int item; };
template<int Offset, int Id> struct Owner : Before<Offset>, Listener { void method(); };
template<int Id> struct Owner<0, Id> : Listener, Plain4 { void method(); };
template<int Offset, int Id> KEEP void Owner<Offset, Id>::method() { g_isink = Offset + Id; }
template<int Id> KEEP void Owner<0, Id>::method() { g_isink = Id; }
template<class T, int Count> struct MethodConnection : Connection {
    typedef void (T::*Method)();
    Method method;
    KEEP MethodConnection(T* owner, Signal* s, Method m) : Connection(owner, s, Count), method(m) {}
    virtual Connection* clone(Signal* s) { return new MethodConnection(static_cast<T*>(listener), s, method); }
};
template<int Id, int Count> struct FunctionConnection : Connection {
    typedef void (*Function)();
    Function function;
    KEEP FunctionConnection(Listener* owner, Signal* s, Function f) : Connection(owner, s, Count), function(f) {}
    virtual Connection* clone(Signal* s) { return new FunctionConnection(listener, s, function); }
};
KEEP void add(Signal* s, Connection* c)
{
    if (s->head) s->head->next = c;
    c->previous = s->head; c->next = 0; s->head = c;
}
template<class T, int Count> void Signal::connect(T* owner, void (T::*m)())
{
    Signal* s = this; Connection* c = new MethodConnection<T, Count>(owner, s, m);
    if (s->head) s->head->next = c;
    c->previous = s->head; c->next = 0; s->head = c;
}
template<int Id, int Count> void Signal::connect_function(Listener* owner, void (*f)())
{
    Signal* s = this;     Connection* c = new FunctionConnection<Id, Count>(owner, s, f);
    if (s->head) s->head->next = c;
    c->previous = s->head; c->next = 0; s->head = c;
}
template<class T, int Count> KEEP void use_method(int n)
{
    ((Signal*)g_pointer + n)->connect<T, Count>((T*)g_pointer, &T::method);
    ((Signal*)g_pointer)->connect<T, Count>((T*)g_pointer, (void (T::*)())0);
}
template<int Id, int Count> KEEP void use_function(int n)
{
    ((Signal*)g_pointer + n)->connect_function<Id, Count>((Listener*)g_pointer, (void (*)())g_pointer);
    ((Signal*)g_pointer)->connect_function<Id, Count>((Listener*)g_pointer, 0);
}
#define COUNTS(o) use_method<Owner<o, 1>, 0>, use_method<Owner<o, 1>, 1>, use_method<Owner<o, 1>, 2>, \
    use_method<Owner<o, 1>, 3>, use_method<Owner<o, 1>, 4>, use_method<Owner<o, 1>, 5>, use_method<Owner<o, 1>, 6>
void (* volatile k_signal[])(int) = { COUNTS(0), COUNTS(8), COUNTS(0x10), COUNTS(0x18), COUNTS(0x58), COUNTS(0x68), COUNTS(0x80),
    use_function<1, 0>, use_function<1, 1>, use_function<1, 2>, use_function<1, 3>, use_function<1, 4>,
    use_function<1, 5>, use_function<1, 6> };
// a signal that is a global
struct Emitter { virtual ~Emitter() { while (signal.head) delete signal.head; } Signal signal; Emitter() { signal.head = 0; } };
struct Named : Emitter { Named(const char* name); };
KEEP Named::Named(const char* name) { g_pointer = (void*)name; g_isink = 3; }
Emitter emitter_1; Named emitter_2("one"); Named emitter_3("two");
