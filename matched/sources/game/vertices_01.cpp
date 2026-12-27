// flags: /GS /fp:fast
// The parts of a vertex, from floats into smaller numbers and back, one to four parts at a time.
//
// Guess: vertices. It rests on the kinds of numbers, which are those a graphics card takes.

#include "shared.h"

#include <string.h>

// Keeps a number between two limits. The order of the questions is the client's.
__forceinline float limited_part(float value, float low, float high)
{
    if (value < low) return low;
    if (value <= high) return value;
    return high;
}

// The range of each kind of number.
struct ShortRange {
    typedef short Number;
    static float low() { return -32768.0f; }
    static float high() { return 32767.0f; }
};

struct UnsignedShortRange {
    typedef unsigned short Number;
    static float low() { return 0.0f; }
    static float high() { return 65535.0f; }
};

struct ByteRange {
    typedef unsigned char Number;
    static float low() { return 0.0f; }
    static float high() { return 255.0f; }
};

// Whole parts, limited to the range of the number.
// short: 0x00D980D0 (3), 0x00D98120 (4), 0x00D98170 (2), 0x00D981C0 (1)
// unsigned short: 0x00D98210 (3), 0x00D98260 (4), 0x00D982B0 (2), 0x00D98300 (1)
// unsigned char: 0x00D98820 (3), 0x00D98870 (4), 0x00D988C0 (2), 0x00D98910 (1)
template<class Range, int Count>
void whole_from_floats(typename Range::Number* out, const float* in)
{
    for (int i = 0; i < Count; ++i)
        *out++ = (typename Range::Number)(int)limited_part(in[i], Range::low(), Range::high());
}

// Parts from -1 to 1, spread over the range of the number.
// short: 0x00D983D0 (3), 0x00D98430 (4), 0x00D98490 (2)
// unsigned short: 0x00D98640 (3), 0x00D986A0 (4), 0x00D98700 (2)
// unsigned char: 0x00D989A0 (3), 0x00D989F0 (4), 0x00D98A40 (2)
template<class Range, int Count>
void parts_from_floats(typename Range::Number* out, const float* in)
{
    for (int i = 0; i < Count; ++i)
        *out++ = (typename Range::Number)(int)(limited_part(in[i], -1.0f, 1.0f) * Range::high());
}

// 0x00D971D0 (3), 0x00D97240 (2): the counter goes on and clears the rest of the four.
template<int Count>
void four_ints_from_floats(const float* in, int* out)
{
    int i = 0;
    for (; i < Count; ++i)
        out[i] = (int)through_double(*in++);
    for (; i < 4; ++i)
        out[i] = 0;
}

// Trial for 0x00D97E50 and its neighbours: the pointer moves, the counter counts.
template<int Count>
void floats_from_ints_trial(float* out, const int* in)
{
    for (int i = 0; i < Count; ++i)
        *out++ = through_double((float)in[i]);
}

// Keeps both kinds of conversion for one kind of number and one count.
template<class Range, int Count>
void keep_conversions()
{
    keep_whole(whole_from_floats<Range, Count>);
    keep_whole(parts_from_floats<Range, Count>);
}

// Keeps the conversions of one kind of number for all four counts.
template<class Range>
void keep_all_counts()
{
    keep_conversions<Range, 1>();
    keep_conversions<Range, 2>();
    keep_conversions<Range, 3>();
    keep_conversions<Range, 4>();
}

// Keeps every function, so that the linker does not drop it.
void use_vertices(int)
{
    keep_all_counts<ShortRange>();
    keep_all_counts<UnsignedShortRange>();
    keep_all_counts<ByteRange>();
    keep_whole(four_ints_from_floats<2>);
    keep_whole(four_ints_from_floats<3>);
    keep_whole(floats_from_ints_trial<2>);
    keep_whole(floats_from_ints_trial<3>);
    keep_whole(floats_from_ints_trial<4>);
}

void (*volatile k_vertices)(int) = use_vertices;
