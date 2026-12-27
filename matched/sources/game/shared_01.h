// What the files of this folder share: points, boxes, a character's numbers, and the test's sinks.
//
// All names are descriptions of ours. "Guess" marks those that say more than the code shows.
// Yes-or-no functions return int where the client fills the whole register, and bool where it
// fills only the lowest byte.
//
// A helper that is not in this file has a name of its own: the linker joins functions of the same
// name from different files and takes one of them, even when their contents differ.
#pragma once

#include <stddef.h>

// Results go here, so that the compiler does not drop the calls.
extern volatile int g_isink;
extern volatile float g_fsink;
extern void* volatile g_pointer;

// Takes the address of a function, so that the linker keeps it as it is.
template<class Function>
void keep_whole(Function function)
{
    static Function volatile kept;
    kept = function;
}

// A float that goes through a double and back leaves the client's aligned stack behind, in a loop
// or in a file where some function has a block with an alignment of its own on the stack.
// An inline helper with such a block has no effect; it must stand in the function itself.
__forceinline float through_double(float number)
{
    const double wide = number;
    return (float)wide;
}

// The smaller one, by reference as std::min gives it.
__forceinline const float& smaller(const float& a, const float& b)
{
    return b < a ? b : a;
}

// The larger one, by reference as std::max gives it.
__forceinline const float& larger(const float& a, const float& b)
{
    return a < b ? b : a;
}

struct Point {
    float x, y;

    Point() {}
    Point(float new_x, float new_y) : x(new_x), y(new_y) {}

    float squared_length() const;
    float length() const;
    Point& normalize();
    Point& scale(float factor);
};

struct Box {
    Point low, high;

    Box() {}
    Box(float left, float top, float right, float bottom) : low(left, top), high(right, bottom) {}

    int is_valid() const;
    int contains(const Point& point) const;
    int overlaps(const Box& other) const;
    Point size() const;
    float area_with_border() const;
    Box at_zero() const;

    void unite(const Box& other);
    void intersect(const Box& other);
    Box& set(const Point& position, const Point& size);
    Box& set_size(const Point& size);
    Box& move_to(const Point& position);
    Box& add_to_sides(float left, float top, float right, float bottom);
    Box& scale(float x, float y);
    Box& shrink(const Box& border);
    Box& widen(const Box& border);
    void add(const Point& offset);
    void subtract(const Point& offset);
};
static_assert(sizeof(Box) == 0x10, "a box is four floats");

// The whole-number stats of a character, as in recon/damage.h.
struct WholeStats {
    virtual void slot_0();
    virtual float real_value(int id, int mode);
    virtual int stat(int id, int mode);
    virtual void set_stat(int id, int value);

    float percent(int id, int mode);
};

struct Character {
    char unknown_0[0x104];
    WholeStats stats;

    float divided_by_stat_36(float amount);
};
static_assert(offsetof(Character, stats) == 0x104, "place of the stats");

// A class with that many virtual functions less one: a stand-in for those in front of a known one.
template<int Number>
struct Slots : Slots<Number - 1> {
    virtual void unknown_slot(Slots<Number>*) { g_isink = Number; }
};

template<>
struct Slots<0> {
    virtual void unknown_slot(Slots<0>*) { g_isink = 0; }
};
