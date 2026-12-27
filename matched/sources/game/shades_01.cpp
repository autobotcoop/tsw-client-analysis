// flags: /GS /fp:fast
// Colours with a separate transparency, colours taken apart, and boxes held against each other.

#include "shared.h"

#include <algorithm>

// Puts a part from 0 to 1 into the highest 8 bits, as 0x00B412D0 does it.
__forceinline unsigned with_transparency(unsigned color, float part)
{
    color &= 0xffffff;
    if (part >= 1.0f)
        color |= 0xff000000;
    else if (part > 0)
        color |= (unsigned)(part * 255.0f) << 24;
    return color;
}

struct Shade {
    char unknown_0[0x264];
    unsigned color;
    float transparency;
    unsigned both;

    __declspec(noinline) void set_color(unsigned new_color);
    __declspec(noinline) void set_transparency(float new_transparency);
};

// 0x00B42F00
void Shade::set_color(unsigned new_color)
{
    color = new_color & 0xffffff;
    both = with_transparency(color, transparency);
}

// 0x00B42F80
void Shade::set_transparency(float new_transparency)
{
    transparency = new_transparency;
    both = with_transparency(color, new_transparency);
}

struct SmallShade {
    char unknown_0[0x3c];
    unsigned color;
    float transparency;
    unsigned both;

    __declspec(noinline) void set_color(unsigned new_color);
};

// 0x00BF6BF0
void SmallShade::set_color(unsigned new_color)
{
    color = new_color;
    both = with_transparency(new_color, transparency);
}

struct ColorParts {
    float red, green, blue, rest;
};

struct ColorPartsRestFirst {
    float rest, red, green, blue;
};

// Takes a colour apart into numbers from 0 to 1. The order of the members decides the places.
template<class Parts>
__forceinline Parts taken_apart(unsigned color)
{
    Parts parts;
    parts.red = (color >> 16 & 0xff) * (1.0f / 255.0f);
    parts.green = (color >> 8 & 0xff) * (1.0f / 255.0f);
    parts.blue = (color & 0xff) * (1.0f / 255.0f);
    parts.rest = (color >> 24) * (1.0f / 255.0f);
    return parts;
}

// 0x00C04D90
__declspec(noinline) ColorParts color_parts(unsigned color)
{
    return taken_apart<ColorParts>(color);
}

// 0x008FD550
__declspec(noinline) ColorPartsRestFirst color_parts_rest_first(unsigned color)
{
    return taken_apart<ColorPartsRestFirst>(color);
}

// The smaller one, by value: std::min works with references and gives other bytes.
__forceinline float smallest(float a, float b)
{
    return a < b ? a : b;
}

// The larger one, by value.
__forceinline float largest(float a, float b)
{
    return a > b ? a : b;
}

// 0x00AAD690
void Box::unite(const Box& other)
{
    low.x = smallest(low.x, other.low.x);
    low.y = smallest(low.y, other.low.y);
    high.x = largest(high.x, other.high.x);
    high.y = largest(high.y, other.high.y);
}

// 0x00ACE780
void Box::intersect(const Box& other)
{
    low.x = largest(low.x, other.low.x);
    low.y = largest(low.y, other.low.y);
    high.x = smallest(high.x, other.high.x);
    high.y = smallest(high.y, other.high.y);
}

struct WholeTwo {
    int first, second;
};

struct FloatTwo {
    float first, second;
};

// Guess: a list of values of one kind, 0xb for whole numbers and 0x11 for floats.
struct ValueList {
    char unknown_0[0x14];
    int kind;
    unsigned char gap;
    char unknown_19[3];
    char first_pair[8];
};

// 0x00989610: the float twin of read_pair (0x00989680).
__declspec(noinline) int read_float_pair(const ValueList* list, FloatTwo* out, int index)
{
    if (list->kind == 0x11) {
        const char* const pairs = list->first_pair + list->gap;
        *out = reinterpret_cast<const FloatTwo*>(pairs)[index];
        return 0;
    }
    if (list->kind == 0xb) {
        const char* const pairs = list->first_pair + list->gap;
        const WholeTwo& pair = reinterpret_cast<const WholeTwo*>(pairs)[index];
        const FloatTwo parts = {(float)pair.first, (float)pair.second};
        *out = parts;
        return 0;
    }
    return -1;
}

struct TimedEntry {
    int unknown_0, unknown_4;
    float time;
    int unknown_c, unknown_10;
};

// The order of the entries.
__forceinline bool operator<(const TimedEntry& a, const TimedEntry& b)
{
    return a.time < b.time;
}

// 0x0090D0D0: std::lower_bound, called by this function, over entries of 0x14 bytes.
TimedEntry* first_not_before(TimedEntry* begin, TimedEntry* end, const TimedEntry& entry)
{
    return std::lower_bound(begin, end, entry);
}

struct Stretch {
    int unknown_0;
    float start, length;
};

// A stretch lies before a time when it ends before it.
__forceinline bool operator<(const Stretch& stretch, const float& time)
{
    return stretch.start + stretch.length < time;
}

// 0x00B61BD0: std::lower_bound, called by this function, over entries of 0xc bytes.
Stretch* first_not_over(Stretch* begin, Stretch* end, const float& time)
{
    return std::lower_bound(begin, end, time);
}

struct ThreeBytes {
    unsigned char first, second, third;
};

struct Triple {
    float x, y, z;

    Triple(float new_x, float new_y, float new_z) : x(new_x), y(new_y), z(new_z) {}

    __forceinline Triple times(float factor) const
    {
        return Triple(x * factor, y * factor, z * factor);
    }
    __forceinline Triple minus(float amount) const
    {
        return Triple(through_double(x - amount), through_double(y - amount),
                      through_double(z - amount));
    }
};

struct ByteTable {
    char unknown_0[0x24];
    const unsigned char* bytes;
    int unknown_28;
    int row_size;

    Triple row_as_triple(int row) const;
};

// 0x00CA37C0: three bytes of a row as numbers from -1 to 1.
Triple ByteTable::row_as_triple(int row) const
{
    const ThreeBytes three = *reinterpret_cast<const ThreeBytes*>(bytes + row_size * row);
    const Triple parts(three.first * (1.0f / 255.0f), three.second * (1.0f / 255.0f),
                       three.third * (1.0f / 255.0f));
    return parts.times(2.0f).minus(1.0f);
}
// Calls or keeps every function once, so that the linker does not drop it.
void use_shades(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole(&Box::unite);
    keep_whole(&Box::intersect);
    keep_whole(first_not_before);
    keep_whole(first_not_over);
    keep_whole(&ByteTable::row_as_triple);

    void* const any = g_pointer;
    static_cast<Shade*>(any)->set_color(g_isink);
    static_cast<Shade*>(any)->set_transparency(g_fsink);
    static_cast<SmallShade*>(any)->set_color(g_isink);
    *static_cast<ColorParts*>(any) = color_parts(g_isink);
    *static_cast<ColorPartsRestFirst*>(any) = color_parts_rest_first(g_isink);
    const ValueList* const list = static_cast<const ValueList*>(any);
    g_isink = read_float_pair(list, static_cast<FloatTwo*>(any), g_isink);
}

void (*volatile k_shades)(int) = use_shades;
