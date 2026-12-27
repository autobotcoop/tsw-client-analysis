// flags: /GS /fp:fast
// Curves through four points, distances from a line, and numbers packed into bytes.

#include "lanes.h"
#include "shared.h"

// A vector times one number.
__forceinline __m128 times(const __m128& vector, float factor)
{
    return _mm_mul_ps(_mm_set1_ps(factor), vector);
}

// 0x00818AF0: a point on the Catmull-Rom curve between the second and the third point.
__declspec(noinline) Vector4 curve_point(float share, const __m128& p0, const __m128& p1,
                                         const __m128& p2, const __m128& p3)
{
    const float share_2 = share * share;
    const float share_3 = share_2 * share;
    const __m128 first = _mm_add_ps(times(p1, (share_3 * 3.0f - share_2 * 5.0f + 2.0f) * 0.5f),
                                    times(p0, (share_2 * 2.0f - share_3 - share) * 0.5f));
    const __m128 second = _mm_add_ps(times(p2, (share_2 * 4.0f - share_3 * 3.0f + share) * 0.5f),
                                     times(p3, (share_3 - share_2) * 0.5f));
    return _mm_add_ps(first, second);
}

// 0x00C9D480: the same with the parts added one after the other.
__declspec(noinline) Vector4 curve_point_in_order(float share, const __m128& p0, const __m128& p1,
                                                  const __m128& p2, const __m128& p3)
{
    const float share_2 = share * share;
    const float share_3 = share_2 * share;
    __m128 sum = _mm_add_ps(times(p1, (share_3 * 3.0f - share_2 * 5.0f + 2.0f) * 0.5f),
                            times(p0, (share_2 * 2.0f - share_3 - share) * 0.5f));
    sum = _mm_add_ps(sum, times(p2, (share_2 * 4.0f - share_3 * 3.0f + share) * 0.5f));
    return _mm_add_ps(sum, times(p3, (share_3 - share_2) * 0.5f));
}

// 0x00818A30: the direction of that curve.
__declspec(noinline) Vector4 curve_direction(float share, const __m128& p0, const __m128& p1,
                                             const __m128& p2, const __m128& p3)
{
    const float share_2 = share * share;
    const __m128 part_3 = times(p3, (share_2 * 3.0f - share * 2.0f) * 0.5f);
    const __m128 part_2 = times(p2, (share * 8.0f - share_2 * 9.0f + 1.0f) * 0.5f);
    const __m128 part_1 = times(p1, (share_2 * 9.0f - share * 10.0f) * 0.5f);
    const __m128 part_0 = times(p0, (share * 4.0f - share_2 * 3.0f - 1.0f) * 0.5f);
    __m128 sum = _mm_add_ps(part_3, part_2);
    sum = _mm_add_ps(sum, _mm_add_ps(part_1, part_0));
    return sum;
}

// The cross product, as set_cross_product (0x00876430) makes it.
__forceinline __m128 cross_of(__m128 first, __m128 second)
{
    const __m128 left = _mm_mul_ps(_mm_shuffle_ps(second, second, _MM_SHUFFLE(3, 1, 0, 2)), first);
    const __m128 right = _mm_mul_ps(_mm_shuffle_ps(second, second, _MM_SHUFFLE(3, 0, 2, 1)), first);
    const __m128 mixed_low = _mm_shuffle_ps(left, right, _MM_SHUFFLE(2, 1, 2, 0));
    const __m128 mixed_high = _mm_shuffle_ps(left, right, _MM_SHUFFLE(3, 0, 3, 1));
    return _mm_sub_ps(_mm_shuffle_ps(mixed_low, mixed_high, _MM_SHUFFLE(3, 2, 3, 2)),
                      _mm_shuffle_ps(mixed_low, mixed_high, _MM_SHUFFLE(3, 0, 0, 1)));
}

// 0x0052A870: the squared distance of a point from the line through two others.
__declspec(noinline) float squared_distance_to_line(const __m128& point, const __m128& a,
                                                    const __m128& b)
{
    const __m128 from_a = _mm_sub_ps(point, a);
    const __m128 from_b = _mm_sub_ps(point, b);
    const float area = first_of(sum_of_squares(cross_of(from_b, from_a)));
    const __m128 line = _mm_sub_ps(a, b);
    return area / first_of(sum_of_squares(line));
}

// 0x00C75AE0: the distance itself.
__declspec(noinline) float distance_to_line(const __m128& point, const __m128& a, const __m128& b)
{
    const __m128 from_a = _mm_sub_ps(point, a);
    const __m128 from_b = _mm_sub_ps(point, b);
    const float area = length_of_lanes(cross_of(from_b, from_a));
    const __m128 line = _mm_sub_ps(a, b);
    return area / length_of_lanes(line);
}

// 0x00D58720: how long the vector (1, 1, 1) is behind a matrix.
__declspec(noinline) float stretch_of(const __m128* rows)
{
    __m128 all;
    const float one = 1.0f;
    _mm_store_ss(&all.m128_f32[0], _mm_set_ss(one));
    _mm_store_ss(&all.m128_f32[1], _mm_set_ss(one));
    _mm_store_ss(&all.m128_f32[2], _mm_set_ss(one));
    _mm_store_ss(&all.m128_f32[3], _mm_set_ss(one));
    const __m128 z = _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(2, 2, 2, 2)), rows[2]);
    const __m128 y = _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(1, 1, 1, 1)), rows[1]);
    const __m128 x = _mm_mul_ps(_mm_shuffle_ps(all, all, _MM_SHUFFLE(0, 0, 0, 0)), rows[0]);
    return length_of_lanes(_mm_add_ps(_mm_add_ps(z, y), x));
}

// The smaller whole number by reference, as std::min gives it.
__forceinline const int& smaller_int(const int& a, const int& b)
{
    return b < a ? b : a;
}

// A number from -1 to 1 as a byte.
__forceinline unsigned char signed_part_as_byte(float part)
{
    return (unsigned char)smaller_int((int)((part + 1.0f) * 127.5f), 255);
}

// 0x00D9DDB0
__declspec(noinline) unsigned packed_direction(const Three& direction)
{
    const unsigned x = signed_part_as_byte(direction.x);
    const unsigned y = signed_part_as_byte(direction.y);
    const unsigned z = signed_part_as_byte(direction.z);
    return (z << 8 | y) << 8 | x;
}

// The lowest byte of a number from 0 to 1.
__forceinline unsigned part_as_byte(float part)
{
    return (unsigned)(part * 255.0f) & 0xff;
}

// 0x00C299C0: a colour without transparency.
__declspec(noinline) unsigned packed_color(float red, float green, float blue)
{
    return ((0xff00 | part_as_byte(red)) << 8 | part_as_byte(green)) << 8 | part_as_byte(blue);
}

struct Phases {
    char unknown_0[0x3c];
    int part, now;
    char unknown_44[0x38];
    int parts_in_all;
    char unknown_80[8];
    int fall_start, fall_length;
    int rise_start, rise_length;

    __declspec(noinline) float strength() const;
};
static_assert(offsetof(Phases, rise_length) == 0x94, "place of the last length");

// How much of a length is over, with the part of the current step.
__forceinline float share_of(const int& part, const int& parts_in_all, int passed,
                             const int& length)
{
    return (float)part / (float)parts_in_all / (float)length + (float)passed / (float)length;
}

// 0x004A1AB0: rises from 0 to 1, stays, and falls again.
float Phases::strength() const
{
    if (now < rise_start) return 0;
    if (now < rise_length + rise_start) {
        return share_of(part, parts_in_all, now - rise_start, rise_length);
    }
    if (now < fall_start) return 1.0f;
    if (now < fall_length + fall_start) {
        return 1.0f - share_of(part, parts_in_all, now - fall_start, fall_length);
    }
    return 0;
}

struct Measured {
    char unknown_0[0x1b8];
    Box box;
    char unknown_1c8[0x2b8];
    int kind;

    __forceinline Box own_box() const { return box; }
    __declspec(noinline) Point needed_size() const;
};
static_assert(offsetof(Measured, kind) == 0x480, "place of the kind");

// 0x00AE5100: width, height or both, by the kind.
Point Measured::needed_size() const
{
    const Box own = own_box();
    switch (kind) {
    case 4:
    case 7:
        return Point(own.high.x - own.low.x, 0);
    case 5:
    case 8:
        return Point(0, own.high.y - own.low.y);
    case 9:
        return Point(own.high.x - own.low.x, own.high.y - own.low.y);
    case 2:
    case 3:
    case 6:
        return Point(0, 0);
    }
    return Point(0, 0);
}

// Calls every function once, so that the linker does not drop it.
void use_curves(int)
{
    // Only for the match: this block makes the compiler align the stack, as in conditions.cpp.
    __declspec(align(16)) float aligned_block[4] = {g_fsink, 0, 0, 0};
    g_pointer = aligned_block;
    g_fsink = aligned_block[0];

    void* const any = g_pointer;
    __m128* const out = static_cast<__m128*>(any);
    out[0] = curve_point(g_fsink, out[1], out[2], out[3], out[4]).all;
    out[5] = curve_point_in_order(g_fsink, out[1], out[2], out[3], out[4]).all;
    out[6] = curve_direction(g_fsink, out[1], out[2], out[3], out[4]).all;
    g_fsink = squared_distance_to_line(out[1], out[2], out[3]);
    g_fsink = distance_to_line(out[1], out[2], out[3]);
    g_fsink = stretch_of(out);
    g_isink = packed_direction(*static_cast<const Three*>(any));
    g_isink = packed_color(g_fsink, g_fsink, g_fsink);
    g_fsink = static_cast<const Phases*>(any)->strength();
    *static_cast<Point*>(any) = static_cast<const Measured*>(any)->needed_size();
}

void (*volatile k_curves)(int) = use_curves;
