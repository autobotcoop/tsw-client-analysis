// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind\src
// Functions with at most one argument.
#include "kinds.h"

// Gives the functions with one result and one argument to scripts.
template<class Result, class First>
void add_one(Kind& kind, lua_State* state)
{
    kind.def("one", &Holder::one<Result, First>).def("look_one", &Holder::look_one<Result, First>);
    luabind::module(state)[luabind::def("plain_one", &plain_one<Result, First>)];
}

// Gives one result with every argument.
template<class Result>
__declspec(noinline) void add_arguments(Kind& kind, lua_State* state)
{
    kind.def("none", &Holder::none<Result>).def("look", &Holder::look<Result>);
    luabind::module(state)[luabind::def("plain_none", &plain_none<Result>)];
    add_one<Result, int>(kind, state);
    add_one<Result, unsigned>(kind, state);
    add_one<Result, float>(kind, state);
    add_one<Result, bool>(kind, state);
    add_one<Result, const char*>(kind, state);
    add_one<Result, const std::string&>(kind, state);
    add_one<Result, Holder*>(kind, state);
    add_one<Result, const Place&>(kind, state);
    add_one<Result, Mark>(kind, state);
    add_one<Result, const luabind::object&>(kind, state);
}
// Runs the registration.
int start_one_c(int number)
{
    lua_State* const state = luaL_newstate();
    Kind kind("Holder");
    add_arguments<std::string>(kind, state);
    add_arguments<Place>(kind, state);
    add_arguments<unsigned>(kind, state);
    add_arguments<Mark>(kind, state);
    luabind::module(state)[kind];
    return number;
}

int g_one_c = start_one_c(g_isink);
