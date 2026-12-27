// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_4\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_4\luabind\src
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
#include <luabind/operator.hpp>

// A place in space with the operators that scripts use.
struct Vector : Place {
    Vector() {}
    Vector(float first, float second, float third)
    {
        across = first;
        up = second;
        deep = third;
    }
    explicit Vector(const luabind::object& value) { across = (float)value.is_valid(); }
    bool operator==(const Vector& other) const { return across == other.across; }
    Vector operator+(const Vector& other) const { return Vector(across + other.across, up, deep); }
    Vector operator-(const Vector& other) const { return Vector(across - other.across, up, deep); }
    Vector operator*(float size) const { return Vector(across * size, up, deep); }
};

// A named thing of the game's data.
template<int number>
struct Resource {
    unsigned kind;
    unsigned index;
    explicit Resource(unsigned next) : kind(number), index(next) {}
    Resource(unsigned next, unsigned second) : kind(second), index(next) {}
    Resource(unsigned next, unsigned second, unsigned third) : kind(second + third), index(next) {}
    bool operator==(const Resource& other) const { return index == other.index; }
};

// A named thing with a text.
template<int number>
struct Named {
    std::string name;
    explicit Named(const std::string& text) : name(text) {}
    Named(const std::string& text, const std::string& more, const std::string& last)
        : name(text + more + last)
    {
    }
    bool operator==(const Named& other) const { return name == other.name; }
};

// Registers one class of data.
template<int number>
__declspec(noinline) void add_resource(lua_State* state)
{
    using namespace luabind;
    typedef Resource<number> Data;
    typedef Named<number> Text;
    module(state)[class_<Data>("Data")
                      .def(constructor<unsigned>())
                      .def(constructor<unsigned, unsigned>())
                      .def(constructor<unsigned, unsigned, unsigned>())
                      .def(const_self == const_self)
                      .def_readwrite("index", &Data::index),
                  class_<Text>("Text")
                      .def(constructor<std::string>())
                      .def(constructor<std::string, std::string, std::string>())
                      .def(const_self == const_self)
                      .def_readwrite("name", &Text::name)];
}

// Runs the registration.
int start_values(int number)
{
    using namespace luabind;
    lua_State* const state = luaL_newstate();
    module(state)[class_<Vector>("Vector")
                      .def(constructor<>())
                      .def(constructor<Vector>())
                      .def(constructor<object>())
                      .def(constructor<float, float, float>())
                      .def(const_self == const_self)
                      .def(const_self + const_self)
                      .def(const_self - const_self)
                      .def(const_self * float())
                      .def_readwrite("across", &Vector::across)];
    add_resource<1>(state);
    add_resource<2>(state);
    return number;
}

int g_values = start_values(g_isink);