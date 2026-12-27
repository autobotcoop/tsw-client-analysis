// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_3\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_3\luabind\src
// Functions of the kinds that the game's own classes give to scripts.
#include "kinds.h"

// Bases of the game's classes; two of them make a pointer to a member function eight bytes long.
struct FirstBase {
    int first;
    virtual ~FirstBase() {}
    // Gives a mark of the base.
    const Mark& base_mark() const { return *(const Mark*)g_pointer; }
    // Gives a truth value of the base.
    bool base_test() const { return first == g_isink; }
};

// The second base.
struct SecondBase {
    int second;
    virtual ~SecondBase() {}
};

// A class with two bases, as the characters and things of the game have.
template<int number>
struct Body : FirstBase, SecondBase {
    int count;
    // Gives a value of any kind.
    template<class Result>
    Result look() const
    {
        return Maker<Result>::make();
    }
    // Takes one value.
    template<class First>
    void take(First first)
    {
        use(first);
        count = number;
    }
};

// Gives a value of an object that is not changed.
template<class Result, class Object>
Result read(const Object* object)
{
    use(object);
    return Maker<Result>::make();
}
// Registers one class with properties of every kind.
template<int number>
__declspec(noinline) void add_body(lua_State* state)
{
    using namespace luabind;
    typedef Body<number> Thing;
    class_<Thing> kind("Body");
    kind.property("count", &Thing::template look<int>)
        .property("size", &Thing::template look<unsigned>)
        .property("open", &Thing::template look<bool>)
        .property("text", &Thing::template look<const char*>)
        .property("string", &Thing::template look<std::string>)
        .property("place", &Thing::template look<Place>)
        .property("mark", &Thing::template look<Mark>)
        .property("base_mark", &Thing::base_mark)
        .property("base_test", &Thing::base_test);
    kind.def("take", &Thing::template take<int>)
        .def("take", &Thing::template take<bool>)
        .def("take", &Thing::template take<const char*>)
        .def("take", &Thing::template take<unsigned>);
    kind.property("read_count", &read<int, Thing>)
        .property("read_size", &read<unsigned, Thing>)
        .property("read_open", &read<bool, Thing>)
        .property("read_text", &read<const char*, Thing>)
        .property("read_string", &read<std::string, Thing>)
        .property("read_place", &read<Place, Thing>)
        .property("read_object", &read<object, Thing>)
        .property("read_other", &read<Thing*, Thing>);
    module(state)[kind];
}

// Runs the registration.
int start_bodies(int number)
{
    lua_State* const state = luaL_newstate();
    add_body<1>(state);
    return number;
}

int g_bodies = start_bodies(g_isink);