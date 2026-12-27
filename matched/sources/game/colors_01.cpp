// flags: /GS /fp:fast
// Colours in one number, four numbers held against each other, and a few stats.

#include "shared.h"

#include <cmath>
#include <math.h>

// Four parts from 0 to 1 in one number with 8 bits each, the first in the highest place.
__forceinline unsigned packed_color(float first, float second, float third, float fourth)
{
    unsigned color = (unsigned char)(int)(first * 255.0f);
    color = color << 8 | (unsigned char)(int)(second * 255.0f);
    color = color << 8 | (unsigned char)(int)(third * 255.0f);
    return color << 8 | (unsigned char)(int)(fourth * 255.0f);
}

struct ManyColors {
    char unknown_0[0xb4];
    unsigned colors[4];  // the count is a guess, nothing here asks for it
};

// 0x00D8ADE0
void set_color(ManyColors* object, int index, float first, float second, float third, float fourth)
{
    object->colors[index] = packed_color(first, second, third, fourth);
}

struct OneColor {
    char unknown_0[0x2c];
    unsigned color;
};

// 0x00DDAE30
void set_color(OneColor* object, float first, float second, float third, float fourth)
{
    object->color = packed_color(first, second, third, fourth);
}

// 0x00B412D0: puts a part from 0 to 1 into the highest 8 bits.
__declspec(noinline) unsigned with_highest_part(unsigned color, float part)
{
    color &= 0xffffff;
    if (part >= 1.0f)
        color |= 0xff000000;
    else if (part > 0)
        return (unsigned)(part * 255.0f) << 24 | color;
    return color;
}

struct FourParts {
    float x, y, z, w;

    int is_same(const FourParts& other) const;
    int is_other(const FourParts& other) const;
};

// 0x00988300
int FourParts::is_same(const FourParts& other) const
{
    return x == other.x && y == other.y && z == other.z && w == other.w;
}

// 0x00ACE730
int FourParts::is_other(const FourParts& other) const
{
    return !(x == other.x && y == other.y && z == other.z && w == other.w);
}

// Whether two numbers are so close that the difference does not count.
__forceinline bool is_near(float a, float b)
{
    return 0.00001f > through_double(fabsf(a - b));
}

// 0x00C7F1F0
__declspec(noinline) int is_near_in_three(const FourParts* a, const FourParts* b)
{
    return is_near(a->x, b->x) && is_near(a->y, b->y) && is_near(a->z, b->z);
}

struct Shown {
    char unknown_0[0x240];
    Point corner;
};

struct Showing {
    char unknown_0[0x3f8];
    const Shown* first;
    const Shown* second;

    Point corner(int) const;
};

// 0x00BDC7D0
Point Showing::corner(int) const
{
    const Shown* shown = first;
    if (shown || (shown = second) != 0) {
        const float x = through_double(shown->corner.x - 1.0f);
        const float y = through_double(shown->corner.y - 1.0f);
        return Point(x, y);
    }
    return Point(-1.0f, -1.0f);
}

struct Framed {
    char unknown_0[0x68];
    Box frame;
};

struct Framing {
    char unknown_0[0x424];
    const Framed* framed;

    Point size(int) const;
};

// 0x00BF11A0
Point Framing::size(int) const
{
    if (framed) {
        const Box copy = framed->frame;  // the client copies the box first
        return Point(copy.high.x - copy.low.x, copy.high.y - copy.low.y);
    }
    return Point(61.0f, 61.0f);
}

// 0x0079EED0
float stat_1b_by_stat_1(Character* who)
{
    const float amount = (float)who->stats.stat(0x1b, 0);
    return amount / who->stats.stat(1, 0);
}

struct Fighter {
    char unknown_0[0x104];
    WholeStats stats;

    float stat_by_stat_36(int id, int mode);
};

// 0x009944D0
float Fighter::stat_by_stat_36(int id, int mode)
{
    const float amount = (float)stats.stat(id, mode);
    return amount / (stats.stat(0x36, 0) * 0.4f + 4.6f);
}

// 0x00DBEC90: a number in 16 bits, one for the sign, three before the point and twelve behind it.
__declspec(noinline) float unpack_sixteen_bits(unsigned bits)
{
    const float sign = bits & 0x8000 ? -1.0f : 1.0f;
    const unsigned behind = bits & 0xfff;
    const unsigned before = bits >> 12 & 7;
    return (behind * (1.0f / 4096.0f) + before) * sign;
}

struct ReadOut {
    char unknown_0[8];
    float lowered;
    float raised;
};

// 0x00438D90
void set_pair_from_sum(float first, float second, float third, ReadOut* out)
{
    float sum = (first + second + third) * 0.271739f;
    out->raised = sum * 12.0f + 3.0f;
    float limit;
    if (sum > 2.0f) {
        sum += 1.0f;
        limit = 10.0f;
    } else {
        limit = 1.0f;
    }
    out->lowered = smaller(limit, sum);
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_colors(int)
{
    // Only for the match: this block makes the compiler align the stack in the functions of this
    // file that have a double. The client's file must have held something of the kind.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    keep_whole<void (*)(ManyColors*, int, float, float, float, float)>(set_color);
    keep_whole<void (*)(OneColor*, float, float, float, float)>(set_color);
    keep_whole(&FourParts::is_same);
    keep_whole(&FourParts::is_other);
    keep_whole(&Showing::corner);
    keep_whole(&Framing::size);
    keep_whole(stat_1b_by_stat_1);
    keep_whole(&Fighter::stat_by_stat_36);
    keep_whole(set_pair_from_sum);

    g_isink = with_highest_part(g_isink, g_fsink);
    const FourParts* const parts = static_cast<const FourParts*>(g_pointer);
    g_isink = is_near_in_three(parts, parts + g_isink);
    g_fsink = unpack_sixteen_bits(g_isink);
    // 0x009CFA90: from the library. Its address is taken, so that it keeps the ordinary way of
    // passing values, as in the client.
    keep_whole(&_Pow_int<float>);
}

void (*volatile k_colors)(int) = use_colors;
