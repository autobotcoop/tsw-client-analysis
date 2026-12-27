// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_2\luabind\src
// Gives functions with many kinds of arguments and results to scripts, as the game does.
extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <string>

#include <luabind/luabind.hpp>

extern volatile int g_isink;
extern const char* volatile g_text;

// A point in space.
struct Point {
    float across;
    float up;
    float deep;
};

// A class whose functions have many signatures.
template<int number>
struct Many {
    int count;
    float wide;
    bool open;
    virtual ~Many() {}
    void act() { count = number; }
    void set_count(int next) { count = next; }
    void set_wide(float next) { wide = next; }
    void set_open(bool next) { open = next; }
    void set_text(const char* text) { count = text[0]; }
    void set_string(const std::string& text) { count = (int)text.size(); }
    void set_other(Many* other) { count = other->count; }
    void set_point(const Point& place) { wide = place.across; }
    void set_two(int first, int second) { count = first * second; }
    void set_both(float first, float second) { wide = first * second; }
    void set_named(const char* text, int next) { count = text[0] + next; }
    void set_three(float first, float second, float third) { wide = first * second + third; }
    int get_count() const { return count; }
    float get_wide() const { return wide; }
    bool get_open() const { return open; }
    const char* get_text() const { return g_text; }
    std::string get_string() const { return std::string(g_text); }
    Many* get_other() { return this; }
    Point get_point() const
    {
        Point place = {wide, wide, wide};
        return place;
    }
    bool compare(const Many* other) const { return count == other->count; }
    bool has(int next) const { return count == next; }
};

// Takes nothing.
void plain_act()
{
    g_isink = 1;
}
// Takes a whole number.
void plain_count(int next)
{
    g_isink = next;
}
// Takes a decimal.
void plain_wide(float next)
{
    g_isink = (int)next;
}
// Takes a text.
void plain_text(const char* text)
{
    g_isink = text[0];
}
// Takes a text and a number.
void plain_named(const char* text, int next)
{
    g_isink = text[0] + next;
}
// Gives a whole number.
int plain_get()
{
    return g_isink;
}
// Gives a decimal.
float plain_get_wide()
{
    return (float)g_isink;
}
// Gives a truth value.
bool plain_test(int next)
{
    return g_isink == next;
}
// Gives a text.
const char* plain_get_text()
{
    return g_text;
}
// Takes the state of Lua.
void plain_state(lua_State* state)
{
    g_isink = lua_gettop(state);
}
// Takes any value of Lua.
void plain_object(const luabind::object& value)
{
    g_isink = value.is_valid();
}

// Registers one class with all its functions.
template<int number>
__declspec(noinline) void bind_many(lua_State* state)
{
    using namespace luabind;
    typedef Many<number> Kind;
    module(state)[class_<Kind>("Many")
                      .def(constructor<>())
                      .def("act", &Kind::act)
                      .def("set_count", &Kind::set_count)
                      .def("set_wide", &Kind::set_wide)
                      .def("set_open", &Kind::set_open)
                      .def("set_text", &Kind::set_text)
                      .def("set_string", &Kind::set_string)
                      .def("set_other", &Kind::set_other)
                      .def("set_point", &Kind::set_point)
                      .def("set_two", &Kind::set_two)
                      .def("set_both", &Kind::set_both)
                      .def("set_named", &Kind::set_named)
                      .def("set_three", &Kind::set_three)
                      .def("get_count", &Kind::get_count)
                      .def("get_wide", &Kind::get_wide)
                      .def("get_open", &Kind::get_open)
                      .def("get_text", &Kind::get_text)
                      .def("get_string", &Kind::get_string)
                      .def("get_other", &Kind::get_other)
                      .def("get_point", &Kind::get_point)
                      .def("compare", &Kind::compare)
                      .def("has", &Kind::has)
                      .def_readwrite("wide", &Kind::wide)
                      .def_readwrite("open", &Kind::open)
                      .def_readonly("count", &Kind::count)
                      .property("size", &Kind::get_count, &Kind::set_count)];
}

// Registers the plain functions and the point.
int start_many(int number)
{
    using namespace luabind;
    lua_State* const state = luaL_newstate();
    bind_many<1>(state);
    bind_many<2>(state);
    module(
        state)[class_<Point>("Point").def(constructor<>()).def_readwrite("across", &Point::across),
               def("plain_act", &plain_act), def("plain_count", &plain_count),
               def("plain_wide", &plain_wide), def("plain_text", &plain_text),
               def("plain_named", &plain_named), def("plain_get", &plain_get),
               def("plain_get_wide", &plain_get_wide), def("plain_test", &plain_test)];
    module(state)[def("plain_get_text", &plain_get_text), def("plain_state", &plain_state),
                  def("plain_object", &plain_object)];
    return number;
}

int g_many = start_many(g_isink);
