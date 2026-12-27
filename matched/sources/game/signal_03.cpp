// flags: /GS
// Family A: an object that links a listener to a signal.
#define KEEP __declspec(noinline)
extern void* volatile g_pointer; extern volatile int g_isink;
void* far_block(unsigned n);
struct Connection;
struct Listener { virtual void listener_slot(); Connection* first; int pad8, padc; };
struct Signal { int a, b, c; };
struct Connection {
    virtual void connection_slot();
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
template<int Offset> struct Before { virtual void before(); char pad[Offset - 4]; };
template<int Offset> void Before<Offset>::before() { g_isink = Offset; }
struct Plain4 { int item; };
template<int Offset, int Id> struct Owner : Before<Offset>, Listener { void method(); };
template<int Id> struct Owner<0, Id> : Listener, Plain4 { void method(); };
template<int Offset, int Id> KEEP void Owner<Offset, Id>::method() { g_isink = Offset + Id; }
template<int Id> KEEP void Owner<0, Id>::method() { g_isink = Id; }
KEEP void Connection::connection_slot() { g_isink = 7; }
template<class T, int Count> struct MethodConnection : Connection {
    typedef void (T::*Method)();
    Method method;
    KEEP MethodConnection(T* owner, Signal* s, Method m) : Connection(owner, s, Count), method(m) {}
    virtual void connection_slot();
};
template<class T, int Count> void MethodConnection<T, Count>::connection_slot() { g_isink = Count; }
template<int Id, int Count> struct FunctionConnection : Connection {
    typedef void (*Function)();
    Function function;
    KEEP FunctionConnection(Listener* owner, Signal* s, Function f) : Connection(owner, s, Count), function(f) {}
    virtual void connection_slot();
};
template<int Id, int Count> void FunctionConnection<Id, Count>::connection_slot() { g_isink = Id; }
inline void* operator new(unsigned, int) { return far_block(0x28); }
template<class T, int Count> KEEP void use_method(int n)
{
    T* owner = (T*)g_pointer; Signal* s = (Signal*)g_pointer;
    typedef MethodConnection<T, Count> C;
    g_pointer = new (1) C(owner, s + n, &T::method);
    g_pointer = new (1) C((T*)g_pointer, s, &T::method);
}
template<int Id, int Count> KEEP void use_function(int n)
{
    typedef FunctionConnection<Id, Count> C;
    Signal* s = (Signal*)g_pointer;
    g_pointer = new (1) C((Listener*)g_pointer, s + n, (typename C::Function)g_pointer);
    g_pointer = new (1) C((Listener*)g_pointer, s, 0);
}
#define COUNTS(o) use_method<Owner<o, 1>, 0>, use_method<Owner<o, 1>, 1>, use_method<Owner<o, 1>, 2>, \
    use_method<Owner<o, 1>, 3>, use_method<Owner<o, 1>, 4>, use_method<Owner<o, 1>, 5>, use_method<Owner<o, 1>, 6>
void (* volatile k_signal[])(int) = { COUNTS(0), COUNTS(8), COUNTS(0x10), COUNTS(0x58), COUNTS(0x68), COUNTS(0x80),
    use_function<1, 0>, use_function<1, 1>, use_function<1, 2>, use_function<1, 3>, use_function<1, 4>,
    use_function<1, 5>, use_function<1, 6> };
