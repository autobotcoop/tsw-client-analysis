// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_3\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_3\luabind\src
// Registers a few classes and functions with luabind, as the game does, so that the linker keeps
// luabind's own code.
extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <luabind/adopt_policy.hpp>
#include <luabind/luabind.hpp>

extern void* volatile g_pointer;
extern volatile int g_isink;
extern const char* volatile g_text;

// A class that is given to scripts.
template<int number>
struct Scripted {
    int value;
    virtual ~Scripted() {}
    int read(int more) { return value * number + more; }
    void write(int next) { value = next; }
};

// A class with a base.
template<int number>
struct Derived : Scripted<number> {
    float wide;
};

// A plain function that is given to scripts.
int add(int left, int right)
{
    return left + right;
}

// Registers one pair of classes.
template<int number>
__declspec(noinline) void bind(lua_State* state)
{
    using namespace luabind;
    module(state,
           g_text)[class_<Scripted<number>>("Scripted")
                       .def(constructor<>())
                       .def("read", &Scripted<number>::read)
                       .def("write", &Scripted<number>::write)
                       .def_readwrite("value", &Scripted<number>::value)
                       .enum_("kinds")[value("one", 1), value("two", 2)],
                   class_<Derived<number>, Scripted<number>>("Derived").def(constructor<>()),
                   def("add", &add),
                   namespace_("inner")[def("add", &add), class_<Scripted<number + 10>>("Inner").def(
                                                             constructor<>())]];
}

// Opens Lua and uses the classes.
int start_binding(int number)
{
    lua_State* const state = luaL_newstate();
    luabind::open(state);
    bind<1>(state);
    bind<2>(state);
    bind<3>(state);
    bind<4>(state);
    g_isink = luabind::call_function<int>(state, g_text, number);
    luabind::object const table = luabind::globals(state);
    table[g_text] = (Scripted<1>*)g_pointer;
    g_pointer = luabind::object_cast<Scripted<1>*>(table[g_text]);
    luabind::disable_super_deprecation();
    lua_close(state);
    return number;
}

int g_bound = start_binding(g_isink);