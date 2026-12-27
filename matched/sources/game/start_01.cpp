// flags: /GS
// Families B, C, D: start-up code of globals, guards of template members, small functions.
#define KEEP __declspec(noinline)
extern volatile int g_isink; extern void* volatile g_pointer;
struct One { int a; }; struct Two { int b; };
struct Both : One, Two { void method(); };
typedef void (Both::*Method)();
template<int N> struct Thunk { static const Method method; };
template<> const Method Thunk<1>::method = &Both::method;
template<> const Method Thunk<2>::method = &Both::method;
Method plain_method = &Both::method;
KEEP void call_method() { (((Both*)g_pointer)->*Thunk<1>::method)(); (((Both*)g_pointer)->*Thunk<2>::method)();
    (((Both*)g_pointer)->*plain_method)(); }
struct Empty { Empty() {} int value; };
template<class T> struct Holder { static Empty item; };
template<class T> Empty Holder<T>::item;
KEEP void use_items() { Holder<int>::item.value = g_isink; g_isink = Holder<int>::item.value; }
struct Object { virtual ~Object(); virtual int one(); int value; Object(); };
__forceinline Object::~Object() {}
Object::Object() : value(3) {}
KEEP int Object::one() { return 1; }
Object global_object;
struct Plain { virtual ~Plain() {} virtual const char* name(); virtual void nothing(); virtual bool yes(); };
const char* Plain::name() { return "name"; }
void Plain::nothing() {}
bool Plain::yes() { return true; }
int g_number; bool g_flag; float g_float; float g_four[4];
KEEP int get_number() { return g_number; }
KEEP bool get_flag() { return g_flag; }
void __cdecl set_number(int n) { g_number = n; }
void __cdecl set_float(float f) { g_float = f; }
void __cdecl set_four(float a, float b, float c, float d) { g_four[0] = a; g_four[1] = b; g_four[2] = c; g_four[3] = d; }
void set_flag() { g_flag = true; }
double __cdecl get_double() { extern double g_double; return g_double; }
double g_double = 1.5;
void* volatile k_start[] = { (void*)&call_method, (void*)&use_items, (void*)&get_number, (void*)&get_flag, (void*)&set_number,
    (void*)&set_float, (void*)&set_four, (void*)&set_flag, (void*)&get_double };
KEEP void make_plain() { g_pointer = new Plain; g_isink = global_object.one() + global_object.value + (int)g_double + (int)(g_float + g_four[2]); }
void (* volatile k_plain)() = make_plain;
