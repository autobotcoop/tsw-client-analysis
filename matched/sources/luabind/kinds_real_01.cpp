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
// Functions of a character, with the arguments that the game's have.
template<class Result, class Object>
Result act_none(Object* object)
{
    use(object);
    return Maker<Result>::make();
}
// Takes one value more.
template<class Result, class Object, class First>
Result act_one(Object* object, First first)
{
    use(first);
    return act_none<Result>(object);
}
// Takes two values more.
template<class Result, class Object, class First, class Second>
Result act_two(Object* object, First first, Second second)
{
    use(second);
    return act_one<Result>(object, first);
}
// Takes three values more.
template<class Result, class Object, class First, class Second, class Third>
Result act_three(Object* object, First first, Second second, Third third)
{
    use(third);
    return act_two<Result>(object, first, second);
}
// Takes four values more.
template<class Result, class Object, class First, class Second, class Third, class Fourth>
Result act_four(Object* object, First first, Second second, Third third, Fourth fourth)
{
    use(fourth);
    return act_three<Result>(object, first, second, third);
}
// Takes five values more.
template<class Result, class Object, class One, class Two, class Three, class Four, class Five>
Result act_five(Object* object, One first, Two second, Three third, Four fourth, Five fifth)
{
    use(fifth);
    return act_four<Result>(object, first, second, third, fourth);
}

typedef Body<1> Person;
typedef Body<2> Thing;

// Runs the registration.
int start_acts(int number)
{
    using namespace luabind;
    lua_State* const state = luaL_newstate();
    class_<Person> kind("Person");
    kind.def("a", &act_none<void, Person>)
        .def("b", &act_none<object, Person>)
        .def("c", &act_one<void, Person, int>)
        .def("d", &act_one<bool, Person, int>)
        .def("e", &act_one<unsigned, Person, int>)
        .def("f", &act_one<object, Person, unsigned char>)
        .def("g", &act_one<bool, Person, Mark&>)
        .def("h", &act_one<bool, Person, Thing*>)
        .def("i", &act_one<void, Person, const char*>)
        .def("j", &act_one<void, Person, bool>);
    kind.def("k", &act_two<void, Person, unsigned, int>)
        .def("l", &act_two<bool, Person, int, bool>)
        .def("m", &act_two<bool, Person, Mark&, Thing*>)
        .def("n", &act_two<bool, Person, unsigned, Thing*>)
        .def("o", &act_two<void, Person, int, bool>)
        .def("p", &act_two<void, Person, Mark, int>)
        .def("q", &act_three<void, Person, int, int, int>)
        .def("r", &act_three<bool, Person, Mark&, Thing*, bool>)
        .def("s", &act_three<void, Person, int, int, float>)
        .def("t", &act_three<int, const Person, int, bool, int>);
    kind.def("u", &act_four<void, Person, int, int, int, bool>)
        .def("v", &act_four<void, Person, int, int, float, bool>)
        .def("w", &act_four<void, Person, int, int, int, float>)
        .def("x", &act_five<void, Person, int, int, float, Person*, Mark&>)
        .def("y", &act_five<bool, Person, unsigned, Thing*, bool, bool, bool>)
        .def("z", &act_five<void, Person, int, int, int, float, int>);
    module(state)[kind];
    return number;
}

int g_acts = start_acts(g_isink);