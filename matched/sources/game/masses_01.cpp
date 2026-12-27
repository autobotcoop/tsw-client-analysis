// flags: /GS /fp:fast
// Masses of simple bodies, and small calculations with whole numbers.

#include "shared.h"

struct Extent {
    float x, y, z;
};

// The product of those sizes that are not zero.
__forceinline float volume_of(const Extent& size)
{
    float volume = 1.0f;
    if (size.x != 0) volume *= size.x;
    if (size.y != 0) volume *= size.y;
    if (size.z != 0) volume *= size.z;
    return volume;
}

const float k_ball = 4.0f / 3.0f * 3.1415926535f;

// 0x010D9430
float box_mass(const Extent& size, float density)
{
    return volume_of(size) * density;
}

// 0x010D94A0
float box_density(const Extent& size, float mass)
{
    return mass / volume_of(size);
}

// 0x010D9510
float ellipsoid_mass(const Extent& radius, float density)
{
    return volume_of(radius) * k_ball * density;
}

// 0x010D9580
float ellipsoid_density(const Extent& radius, float mass)
{
    return mass / (volume_of(radius) * k_ball);
}

struct Inertia {
    float row[3][3];
    float middle_x, middle_y, middle_z;
    float mass;

    __forceinline void set_diagonal(float x, float y, float z);

    void set_ball(float radius);
    void set_box(const Extent& half);
    void set_ellipsoid(float x, float y, float z);
    void set_cylinder(int axis, float radius, float half_length);
};

// Sets the three numbers of the diagonal, and everything else but the mass to zero.
__forceinline void Inertia::set_diagonal(float x, float y, float z)
{
    row[0][0] = x;
    row[0][1] = 0;
    row[0][2] = 0;
    row[1][0] = 0;
    row[1][1] = y;
    row[1][2] = 0;
    row[2][0] = 0;
    row[2][1] = 0;
    row[2][2] = z;
    middle_x = 0;
    middle_y = 0;
    middle_z = 0;
}

// 0x010D98F0: a ball with density one, as the bodies below.
void Inertia::set_ball(float radius)
{
    mass = k_ball * radius * radius * radius;
    const float part = mass * radius * radius * 0.4f;
    set_diagonal(part, part, part);
}

// 0x010D9810
void Inertia::set_box(const Extent& half)
{
    mass = volume_of(half) * 8.0f;
    const float third = mass * (1.0f / 3.0f);
    set_diagonal((half.y * half.y + half.z * half.z) * third,
                 (half.x * half.x + half.z * half.z) * third,
                 (half.x * half.x + half.y * half.y) * third);
}

// 0x010D9BA0: with products of two different radii, where one would expect sums of squares.
void Inertia::set_ellipsoid(float x, float y, float z)
{
    const Extent radius = {x, y, z};
    mass = volume_of(radius) * k_ball;
    const float part = mass * 0.4f;
    set_diagonal(y * z * part, x * z * part, x * y * part);
}

// 0x010D9970
void Inertia::set_cylinder(int axis, float radius, float half_length)
{
    mass = 3.1415926535f * radius * radius * (half_length * 2.0f);
    const float along = radius * radius * mass * 0.5f;
    const float across =
        (radius * 3.0f * radius + half_length * 4.0f * half_length) * mass * (1.0f / 12.0f);
    switch (axis) {
    case 0:
        set_diagonal(along, across, across);
        break;
    case 1:
        set_diagonal(across, along, across);
        break;
    default:
        set_diagonal(across, across, along);
        break;
    }
}
unsigned __int64 g_ticks;
unsigned __int64 g_ticks_per_second;

// 0x00D0AEB0
__declspec(noinline) double ticks_as_seconds()
{
    return (double)g_ticks / (double)g_ticks_per_second;
}

// A number from 0 to 1 as a byte.
__forceinline unsigned char as_byte(float part)
{
    return (unsigned char)(int)(part * 255.0f);
}

struct ColoredThing {
    char unknown_0[0x30];
    unsigned color[0x13];
};

// 0x00DDAEC0 (place 0x30), 0x00DDAF50 (0x34), 0x00DDAFE0 (0x38), 0x00DDB070 (0x78)
template<int Index>
void set_thing_color(ColoredThing* thing, float first, float second, float third, float fourth)
{
    unsigned color = as_byte(first);
    color = color << 8 | as_byte(second);
    color = color << 8 | as_byte(third);
    color = color << 8 | as_byte(fourth);
    thing->color[Index] = color;
}

struct ThreeNumbers {
    float first, second, third;
};

// 0x006D1740: takes a number like 255128000 apart, three digits for each part of a colour.
__declspec(noinline) void parts_of_decimal(ThreeNumbers* out, int number)
{
    const int first = number / 1000000;
    const int second = (number - first * 1000000) / 1000;
    const int third = number - (first * 1000 + second) * 1000;
    out->first = first * (1.0f / 255.0f);
    out->second = second * (1.0f / 255.0f);
    out->third = third * (1.0f / 255.0f);
}

// The lowest bits in reverse order.
__forceinline unsigned reversed_bits(int number, int bits)
{
    unsigned reversed = 0;
    for (int i = 0; i < bits; ++i) {
        reversed = (number & 1) | reversed << 1;
        number >>= 1;
    }
    return reversed;
}

// 0x00DE9D10: as an "FFT" needs its indexes.
__declspec(noinline) void reverse_bits(float* numbers, int count, int bits)
{
    for (int i = 0; i < count; ++i)
        numbers[i] = (float)reversed_bits((int)numbers[i], bits);
}

// 0x00EAAA20: draws a number towards the lower limit, by the square of its share.
__declspec(noinline) int drawn_to_lower(int number, int from, int to)
{
    if (from == to || number == from || number == to) return number;
    const float low = from > to ? (float)to : (float)from;
    const float high = from > to ? (float)from : (float)to;
    const float range = high - low;
    if (range == 0) return number;
    const float share = (number - low) / range;
    return (int)(share * share * range + low);
}

struct Ranked {
    int unknown_0;
    float rank;
};

struct RankedHeap {
    int unknown_0;
    Ranked** entries;

    __declspec(noinline) void move_up(int index);
};

// 0x00F2CAE0: moves an entry up, until the one above it is smaller.
void RankedHeap::move_up(int index)
{
    int above = (index - 1) / 2;
    Ranked* const moved = entries[index];
    while (index != 0) {
        if (moved->rank > entries[above]->rank) break;
        entries[index] = entries[above];
        index = above;
        above = (index - 1) / 2;
    }
    entries[index] = moved;
}

// Calls or keeps every function once, so that the linker does not drop it.
void use_masses(int)
{
    keep_whole(box_mass);
    keep_whole(box_density);
    keep_whole(ellipsoid_mass);
    keep_whole(ellipsoid_density);
    keep_whole(&Inertia::set_ball);
    keep_whole(&Inertia::set_box);
    keep_whole(&Inertia::set_ellipsoid);
    keep_whole(&Inertia::set_cylinder);
    keep_whole(set_thing_color<0>);
    keep_whole(set_thing_color<1>);
    keep_whole(set_thing_color<2>);
    keep_whole(set_thing_color<0x12>);

    void* const any = g_pointer;
    g_ticks = g_isink;
    g_ticks_per_second = g_isink;
    g_fsink = (float)ticks_as_seconds();
    parts_of_decimal(static_cast<ThreeNumbers*>(any), g_isink);
    reverse_bits(static_cast<float*>(any), g_isink, g_isink);
    g_isink = drawn_to_lower(g_isink, g_isink, g_isink);
    static_cast<RankedHeap*>(any)->move_up(g_isink);
}

void (*volatile k_masses)(int) = use_masses;
