// flags: /GS /DLUABIND_BUILDING /DLUABIND_NO_EXCEPTIONS /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_4\luabind /IC:\Tools\libsrc\build\final\lua_src_patched /IC:\TSW_Analysis\libsrc\dl_luabind_git\04bcb66_4\luabind\src
// Functions of the kinds that the game's own classes give to scripts.
#include "kinds.h"
#include <intrin.h>
#include <luabind/operator.hpp>

// Gives a mark that belongs to something else.
template<>
struct Maker<const Mark&> {
    // Gives the mark.
    static const Mark& make() { return *(const Mark*)g_pointer; }
};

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
// Stands for the count of an object that counts its users itself.
const long k_own_count = 0x3BAA0C40;

struct Counts;

// Destroys an object without users; false if a new user came meanwhile.
bool destroy_unused(Counts* object);

// What a counted pointer points at.
struct Counts {
    void* watchers;
    volatile long users;
    virtual ~Counts() {}
    virtual void unlink() { watchers = 0; }
    virtual void own_release() { g_isink = 2; }
    virtual void own_add() { g_isink = 3; }
    // Adds a user.
    void add()
    {
        if (users != k_own_count) {
            _InterlockedIncrement(&users);
        } else {
            own_add();
        }
    }
    // Takes a user away; destroys the object after the last one.
    void release()
    {
        if (users == k_own_count) {
            own_release();
            return;
        }
        while (_InterlockedDecrement(&users) <= 0) {
            if (destroy_unused(this)) {
                break;
            }
        }
    }
};

// A counted pointer, given to scripts as a value.
template<class Object>
class Counted {
public:
    Counted(const Counted& other) : object_(0)
    {
        if (other.object_) {
            object_ = other.object_;
            object_->add();
        }
    }
    ~Counted()
    {
        if (object_) {
            Object* const old = object_;
            object_ = 0;
            old->release();
        }
    }
    operator Object*() const { return object_; }

private:
    Object* object_;
};

// One kind of counted object.
template<int number>
struct Target : Counts {
    int kind;
};
// Gives a value of the object behind a pointer.
template<class Result, class Pointer>
Result ask(Pointer pointer)
{
    use(pointer);
    return Maker<Result>::make();
}

// Changes the object behind a pointer.
template<class Pointer, class Value>
void change(Pointer pointer, Value value)
{
    use(pointer);
    use(value);
}

// Registers one kind of pointer.
template<int number>
__declspec(noinline) void add_pointer(lua_State* state)
{
    using namespace luabind;
    typedef Counted<Target<number>> Pointer;
    class_<Pointer> kind("Pointer");
    kind.def(tostring(self))
        .def(tostring(const_self))
        .property("count", &ask<int, Pointer>)
        .property("size", &ask<unsigned, Pointer>)
        .property("text", &ask<const char*, Pointer>)
        .property("mark", &ask<Mark, Pointer>)
        .property("place", &ask<Place, Pointer>, &change<Pointer, Place>)
        .property("person", &ask<Body<1>*, Pointer>)
        .property("open", &ask<bool, Pointer>, &change<Pointer, bool>)
        .property("base_mark", &ask<const Mark&, Pointer>)
        .property("object", &ask<object, Pointer>);
    module(state)[kind];
}

// Runs the registration.
int start_pointers(int number)
{
    lua_State* const state = luaL_newstate();
    add_pointer<1>(state);
    add_pointer<2>(state);
    return number;
}

int g_pointers = start_pointers(g_isink);