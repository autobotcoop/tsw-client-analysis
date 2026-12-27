// Shared by the files that give functions of many kinds to scripts.
#pragma once
extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <string>

#include <luabind/luabind.hpp>

extern void* volatile g_pointer;
extern volatile int g_isink;
extern const char* volatile g_text;

// A point in space.
struct Place {
    float across;
    float up;
    float deep;
};

// A number that stands for a thing of the game.
struct Mark {
    unsigned kind;
    unsigned number;
};

struct Holder;

// Makes a value of any kind from what the program does not know beforehand.
template<class Value>
struct Maker {
    // Gives the value.
    static Value make() { return *(Value*)g_pointer; }
};

// The same for a function without a result.
template<>
struct Maker<void> {
    // Gives nothing.
    static void make() { g_isink = 1; }
};

// The same for a text.
template<>
struct Maker<const char*> {
    // Gives the text.
    static const char* make() { return g_text; }
};

// Notes that a value was used.
template<class Value>
void use(const Value& value)
{
    g_pointer = (void*)&value;
}

// A class with functions of every kind.
struct Holder {
    int count;
    unsigned size;
    float wide;
    double exact;
    bool open;
    Place place;
    Mark mark;
    std::string text;
    Holder* next;
    virtual ~Holder() {}
    // Takes nothing.
    template<class Result>
    Result none()
    {
        return Maker<Result>::make();
    }
    // Takes nothing and changes nothing.
    template<class Result>
    Result look() const
    {
        return Maker<Result>::make();
    }
    // Takes one value.
    template<class Result, class First>
    Result one(First first)
    {
        use(first);
        return Maker<Result>::make();
    }
    // Takes one value and changes nothing.
    template<class Result, class First>
    Result look_one(First first) const
    {
        use(first);
        return Maker<Result>::make();
    }
    // Takes two values.
    template<class Result, class First, class Second>
    Result two(First first, Second second)
    {
        use(first);
        use(second);
        return Maker<Result>::make();
    }
    // Takes three values.
    template<class Result, class First, class Second, class Third>
    Result three(First first, Second second, Third third)
    {
        use(first);
        use(second);
        use(third);
        return Maker<Result>::make();
    }
};

// Takes nothing.
template<class Result>
Result plain_none()
{
    return Maker<Result>::make();
}

// Takes one value.
template<class Result, class First>
Result plain_one(First first)
{
    use(first);
    return Maker<Result>::make();
}

// Takes two values.
template<class Result, class First, class Second>
Result plain_two(First first, Second second)
{
    use(first);
    use(second);
    return Maker<Result>::make();
}

typedef luabind::class_<Holder> Kind;
