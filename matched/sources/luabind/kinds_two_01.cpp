// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind\src
// Functions with two and three arguments, constructors and members.
#include "kinds.h"

// Gives the functions with two arguments to scripts.
template<class First, class Second>
void add_two(Kind& kind, lua_State* state)
{
    kind.def("two", &Holder::two<void, First, Second>);
    luabind::module(state)[luabind::def("plain_two", &plain_two<void, First, Second>)];
}

// Runs the registration.
int start_two(int number)
{
    lua_State* const state = luaL_newstate();
    Kind kind("Holder");
    add_two<int, int>(kind, state);
    add_two<int, float>(kind, state);
    add_two<int, bool>(kind, state);
    add_two<int, const char*>(kind, state);
    add_two<int, const std::string&>(kind, state);
    add_two<int, Holder*>(kind, state);
    add_two<int, const Place&>(kind, state);
    add_two<int, Mark>(kind, state);
    add_two<float, int>(kind, state);
    add_two<float, float>(kind, state);
    add_two<float, bool>(kind, state);
    add_two<float, const char*>(kind, state);
    add_two<float, const std::string&>(kind, state);
    add_two<float, Holder*>(kind, state);
    add_two<float, const Place&>(kind, state);
    add_two<float, Mark>(kind, state);
    add_two<bool, int>(kind, state);
    add_two<bool, float>(kind, state);
    add_two<bool, bool>(kind, state);
    add_two<bool, const char*>(kind, state);
    add_two<bool, const std::string&>(kind, state);
    add_two<bool, Holder*>(kind, state);
    add_two<bool, const Place&>(kind, state);
    add_two<bool, Mark>(kind, state);
    add_two<const char*, int>(kind, state);
    add_two<const char*, float>(kind, state);
    add_two<const char*, bool>(kind, state);
    add_two<const char*, const char*>(kind, state);
    add_two<const char*, const std::string&>(kind, state);
    add_two<const char*, Holder*>(kind, state);
    add_two<const char*, const Place&>(kind, state);
    add_two<const char*, Mark>(kind, state);
    add_two<const std::string&, int>(kind, state);
    add_two<const std::string&, float>(kind, state);
    add_two<const std::string&, bool>(kind, state);
    add_two<const std::string&, const char*>(kind, state);
    add_two<const std::string&, const std::string&>(kind, state);
    add_two<const std::string&, Holder*>(kind, state);
    add_two<const std::string&, const Place&>(kind, state);
    add_two<const std::string&, Mark>(kind, state);
    add_two<Holder*, int>(kind, state);
    add_two<Holder*, float>(kind, state);
    add_two<Holder*, bool>(kind, state);
    add_two<Holder*, const char*>(kind, state);
    add_two<Holder*, const std::string&>(kind, state);
    add_two<Holder*, Holder*>(kind, state);
    add_two<Holder*, const Place&>(kind, state);
    add_two<Holder*, Mark>(kind, state);
    add_two<const Place&, int>(kind, state);
    add_two<const Place&, float>(kind, state);
    add_two<const Place&, bool>(kind, state);
    add_two<const Place&, const char*>(kind, state);
    add_two<const Place&, const std::string&>(kind, state);
    add_two<const Place&, Holder*>(kind, state);
    add_two<const Place&, const Place&>(kind, state);
    add_two<const Place&, Mark>(kind, state);
    add_two<Mark, int>(kind, state);
    add_two<Mark, float>(kind, state);
    add_two<Mark, bool>(kind, state);
    add_two<Mark, const char*>(kind, state);
    add_two<Mark, const std::string&>(kind, state);
    add_two<Mark, Holder*>(kind, state);
    add_two<Mark, const Place&>(kind, state);
    add_two<Mark, Mark>(kind, state);
    kind.def("three", &Holder::three<void, float, float, float>)
        .def("three", &Holder::three<void, int, int, int>)
        .def("three", &Holder::three<void, const char*, int, int>)
        .def("three", &Holder::three<void, const char*, const char*, bool>)
        .def("three", &Holder::three<void, const Place&, float, bool>)
        .def_readwrite("count", &Holder::count)
        .def_readwrite("size", &Holder::size)
        .def_readwrite("wide", &Holder::wide)
        .def_readwrite("exact", &Holder::exact)
        .def_readwrite("open", &Holder::open)
        .def_readwrite("place", &Holder::place)
        .def_readwrite("mark", &Holder::mark)
        .def_readwrite("text", &Holder::text)
        .def_readwrite("next", &Holder::next);
    luabind::module(state)[kind];
    return number;
}

int g_two = start_two(g_isink);
