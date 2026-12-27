// flags: /GS /fp:fast
// Functions of one class with a box at 0x1b8 that moves and resizes itself.
//
// Guess: a window of the interface. It rests on the box, on the changes to it that all go through
// one virtual function, and on the two numbers at 0x2c4 that are taken from a point (scrolling).

#include "shared.h"

// A table of functions with this many slots before the ones we need. Each level adds one virtual
// function; the parameter only makes each of them a new one.
template<int Count>
struct SlotNumber {};

template<int Count>
struct SlotsBefore : SlotsBefore<Count - 1> {
    virtual void unknown_slot(SlotNumber<Count>);
};

template<>
struct SlotsBefore<1> {
    virtual void unknown_slot(SlotNumber<1>);
};

struct Placeable : SlotsBefore<45> {
    virtual void set_place(const Box& new_place);  // slot 45
};

// Twelve more slots behind slot 45.
template<int Count>
struct SlotsAfter : SlotsAfter<Count - 1> {
    virtual void unknown_later_slot(SlotNumber<Count>);
};

template<>
struct SlotsAfter<0> : Placeable {};

struct Window : SlotsAfter<12> {
    virtual void point_at(const Point& point, int unknown);  // slot 58

    char unknown_4[0x1b4];
    Box place;
    char unknown_1c8[0xfc];
    Point scroll;

    Point size() const;
    void move_by(const Point& offset);
    void move_by(float x, float y);
    void grow_by(float x, float y);
    void set_size(float width, float height);
    void point_inside(float x, float y, int unknown);
};
static_assert(offsetof(Window, place) == 0x1b8, "place of the box");
static_assert(offsetof(Window, scroll) == 0x2c4, "place of the scrolling");

// 0x00AEE0E0
Point Window::size() const
{
    const Box copy = place;  // the client copies the box first
    return Point(copy.high.x - copy.low.x, copy.high.y - copy.low.y);
}

// 0x00AF2290
void Window::move_by(const Point& offset)
{
    set_place(Box(place.low.x + offset.x, place.low.y + offset.y, place.high.x + offset.x,
                  place.high.y + offset.y));
}

// 0x00AF2300
void Window::move_by(float x, float y)
{
    set_place(Box(place.low.x + x, place.low.y + y, place.high.x + x, place.high.y + y));
}

// 0x00AF24E0
void Window::grow_by(float x, float y)
{
    set_place(Box(place.low.x, place.low.y, place.high.x + x, place.high.y + y));
}

// 0x00AF25A0
void Window::set_size(float width, float height)
{
    set_place(Box(place.low.x, place.low.y, place.low.x + width, place.low.y + height));
}

// 0x00AF2CC0
void Window::point_inside(float x, float y, int unknown)
{
    point_at(Point(x - scroll.x, y - scroll.y), unknown);
}

struct Cells {
    int columns, rows;

    Cells(int new_columns, int new_rows) : columns(new_columns), rows(new_rows) {}
};

// Guess: a grid. Two points are added, cut to whole numbers and counted up by one.
struct Grid {
    char unknown_0[0x458];
    Point origin;
    Point extent;

    Cells cells() const;
};
static_assert(offsetof(Grid, extent) == 0x460, "place of the second point");

// 0x00BE0F20
Cells Grid::cells() const
{
    const Point end(extent.x + origin.x, extent.y + origin.y);
    return Cells((int)end.x + 1, (int)end.y + 1);
}

struct WithWholeNumber : SlotsBefore<20> {
    virtual void set(int number);  // slot 20
};

struct PassingOn {
    char unknown_0[0x90];
    WithWholeNumber* target;

    void set(float number);
};

// 0x00FA05B0
void PassingOn::set(float number)
{
    target->set((int)number);
}

// Keeps every function, so that the linker does not drop it.
void use_windows(int)
{
    keep_whole(&Window::size);
    keep_whole<void (Window::*)(const Point&)>(&Window::move_by);
    keep_whole<void (Window::*)(float, float)>(&Window::move_by);
    keep_whole(&Window::grow_by);
    keep_whole(&Window::set_size);
    keep_whole(&Window::point_inside);
    keep_whole(&Grid::cells);
    keep_whole(&PassingOn::set);
}

void (*volatile k_windows)(int) = use_windows;
