// flags: /GS /fp:fast
// Scroll positions, points on whole numbers, limits of a cloud of points, stored values.

#include "lanes.h"
#include "shared.h"

#include <windows.h>

#include <math.h>
#include <vector>

// The next whole number below. The way through a double is in the client too: it aligns the stack.
__forceinline float rounded_down(float number)
{
    const double wide = number;
    return floorf((float)wide);
}

// Guess: the bar of a scrolled view.
struct ScrollBar {
    char unknown_0[0x460];
    float step, position;
};

struct ScrollAxis {
    char unknown_0[0x408];
    const ScrollBar* bar;
};

struct ScrolledView {
    char unknown_0[0x3fc];
    const ScrollAxis* axis[2];
};

struct ScrolledWindow {
    char unknown_0[0x3f8];
    const ScrolledView* view[6];
};
static_assert(sizeof(ScrolledWindow) == 0x410, "the last view lies at 0x40c");

// The position on a whole step below, or 1 without a view.
//
// 0x01040460 (view 0, axis 0), 0x01040510 (0, 1), 0x01044110 (4, 0), 0x010441C0 (4, 1),
// 0x01044270 (5, 0), 0x01044320 (5, 1)
template<int View, int Axis>
__declspec(noinline) int scroll_position(const ScrolledWindow* window)
{
    const ScrolledView* const view = window->view[View];
    if (view) {
        const ScrollBar* const bar = view->axis[Axis]->bar;
        float position;
        if (bar->step > 0)
            position = rounded_down(bar->position / bar->step) * bar->step;
        else
            position = bar->position;
        return (int)position;
    }
    return 1;
}

struct GridPoint {
    float x, y;

    GridPoint() {}
    GridPoint(float new_x, float new_y) : x(new_x), y(new_y) {}

    GridPoint& round_down();
    GridPoint on_grid() const;
};

// 0x00A9A4D0
GridPoint& GridPoint::round_down()
{
    x = rounded_down(x);
    y = rounded_down(y);
    return *this;
}

// 0x00ACED50
GridPoint GridPoint::on_grid() const
{
    return GridPoint(rounded_down(x), rounded_down(y));
}

// Three floats without functions of their own, so that a list of them is a plain list.
struct CloudPoint {
    float x, y, z;
};

struct Cloud {
    int unknown_0, unknown_4;
    std::vector<CloudPoint> points;

    __declspec(noinline) Three highest() const;
    __declspec(noinline) Three lowest() const;
};
static_assert(offsetof(Cloud, points) == 8, "place of the points");

// 0x0094CDB0
Three Cloud::highest() const
{
    float x = -1.0e12f;
    float y = -1.0e12f;
    float z = -1.0e12f;
    for (std::vector<CloudPoint>::const_iterator i = points.begin(); i != points.end(); ++i) {
        x = larger(x, i->x);
        y = larger(y, i->y);
        z = larger(z, i->z);
    }
    return Three(x, y, z);
}

// 0x0094CE50
Three Cloud::lowest() const
{
    float x = 1.0e12f;
    float y = 1.0e12f;
    float z = 1.0e12f;
    for (std::vector<CloudPoint>::const_iterator i = points.begin(); i != points.end(); ++i) {
        x = smaller(x, i->x);
        y = smaller(y, i->y);
        z = smaller(z, i->z);
    }
    return Three(x, y, z);
}

struct WholeFour {
    int first, second, third, fourth;
};

struct FloatFour {
    float first, second, third, fourth;
};

// Guess: a list of values of one kind; 0xa stands for four whole numbers, 0x10 for four floats.
struct FourList {
    char unknown_0[0x14];
    int kind;
    unsigned char gap;
    char unknown_19[3];
    char first_four[0x10];
};

// The entries of a list, taken as a kind that the caller has checked.
template<class Entry>
__forceinline const Entry* entries_of(const FourList& list)
{
    return reinterpret_cast<const Entry*>(list.first_four + list.gap);
}

// The first parameter is not used; the client hands the list over as the last one.
struct FourReader {
    __declspec(noinline) int read_whole(WholeFour* out, int index, const FourList& list) const;
    __declspec(noinline) int read_float(FloatFour* out, int index, const FourList& list) const;
};

// 0x00989570
int FourReader::read_whole(WholeFour* out, int index, const FourList& list) const
{
    if (list.kind == 0xa) {
        *out = entries_of<WholeFour>(list)[index];
        return 0;
    }
    if (list.kind == 0x10) {
        const FloatFour& four = entries_of<FloatFour>(list)[index];
        const WholeFour parts = {(int)four.first, (int)four.second, (int)four.third,
                                 (int)four.fourth};
        *out = parts;
        return 0;
    }
    return -1;
}

// 0x009894C0
int FourReader::read_float(FloatFour* out, int index, const FourList& list) const
{
    if (list.kind == 0x10) {
        *out = entries_of<FloatFour>(list)[index];
        return 0;
    }
    if (list.kind == 0xa) {
        const WholeFour& four = entries_of<WholeFour>(list)[index];
        const FloatFour parts = {(float)four.first, (float)four.second, (float)four.third,
                                 (float)four.fourth};
        *out = parts;
        return 0;
    }
    return -1;
}

struct TableColor {
    float red, green, blue, rest;

    TableColor() {}
    TableColor(float new_red, float new_green, float new_blue, float new_rest)
        : red(new_red), green(new_green), blue(new_blue), rest(new_rest)
    {
    }
};

struct ColorTable {
    char unknown_0[0x10];
    const char* bytes;
    int row_size;

    __declspec(noinline) TableColor color_at(int row) const;
};

// 0x00C9E880: a colour as four numbers from 0 to 1; white without a table.
TableColor ColorTable::color_at(int row) const
{
    if (!bytes) return TableColor(1.0f, 1.0f, 1.0f, 1.0f);
    const unsigned color = *reinterpret_cast<const unsigned*>(bytes + row_size * row);
    TableColor parts;
    parts.red = (unsigned char)color * (1.0f / 255.0f);
    parts.green = (unsigned char)(color >> 8) * (1.0f / 255.0f);
    parts.blue = (unsigned char)(color >> 16) * (1.0f / 255.0f);
    parts.rest = (unsigned char)(color >> 24) * (1.0f / 255.0f);
    return parts;
}

struct Quaternion {
    float x, y, z, w;

    __declspec(noinline) __m128 inverse() const;
};

// 0x00527FB0: the turn back; zero for a quaternion of zeros.
__m128 Quaternion::inverse() const
{
    const float squares = x * x + y * y + z * z + w * w;
    float factor = 0;
    if (squares != 0) factor = 1.0f / squares;
    return _mm_set_ps(w * factor, -(z * factor), -(y * factor), -(x * factor));
}

struct CurveKey {
    float before, after;
    int unknown_8;
    unsigned waiting;
    int unknown_10, unknown_14, unknown_18;
};

struct Curves {
    CRITICAL_SECTION section;
    std::vector<std::vector<CurveKey>> keys;
    std::vector<CurveKey> defaults;

    __declspec(noinline) bool is_moving(int index);
};
static_assert(offsetof(Curves, defaults) == 0x28, "place of the defaults");

// Holds a section as long as it lives.
struct HeldSection {
    CRITICAL_SECTION* section;

    __forceinline explicit HeldSection(CRITICAL_SECTION* held) : section(held)
    {
        if (section) EnterCriticalSection(section);
    }
    __forceinline ~HeldSection() { LeaveCriticalSection(section); }
};

// 0x0096D2A0: the first key of a curve, or its default, still changes or waits.
bool Curves::is_moving(int index)
{
    const HeldSection held(&section);
    const CurveKey* key = &*keys[index].begin();
    if (keys[index].begin() == keys[index].end()) key = &defaults[index];
    return fabs(key->before - key->after) > 0.00001 || key->waiting > 0;
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_scrolls(int number)
{
    // Only for the match: this block makes the compiler align the stack, as in conditions.cpp.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&GridPoint::round_down);
    keep_whole(&GridPoint::on_grid);

    void* const any = g_pointer;
    const ScrolledWindow* const window = static_cast<const ScrolledWindow*>(any);
    g_isink = scroll_position<0, 0>(window);
    g_isink = scroll_position<0, 1>(window);
    g_isink = scroll_position<4, 0>(window);
    g_isink = scroll_position<4, 1>(window);
    g_isink = scroll_position<5, 0>(window);
    g_isink = scroll_position<5, 1>(window);

    const Cloud* const cloud = static_cast<const Cloud*>(any);
    *static_cast<Three*>(any) = cloud->highest();
    *static_cast<Three*>(any) = cloud->lowest();
    const FourList& list = *static_cast<const FourList*>(any);
    const FourReader* const reader = static_cast<const FourReader*>(any);
    g_isink = reader->read_whole(static_cast<WholeFour*>(any), number, list);
    g_isink = reader->read_float(static_cast<FloatFour*>(any), number, list);
    *static_cast<TableColor*>(any) = static_cast<const ColorTable*>(any)->color_at(number);
    *static_cast<__m128*>(any) = static_cast<const Quaternion*>(any)->inverse();
    g_isink = static_cast<Curves*>(any)->is_moving(number);
}

void (*volatile k_scrolls)(int) = use_scrolls;
